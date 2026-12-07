"""Bounded validation of literal JOSE imports without executing JavaScript.

Only public metadata survives parsing. Noncanonical or unsupported material is
unresolved; this is deliberately narrower than every runtime's import behavior.
"""
import base64
import binascii
import re
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519, x25519
from .jose_keys import KeyObject, generated_pair

IMPORT_METHODS = {'importJWK', 'importPKCS8', 'importSPKI', 'importX509'}
UNRESOLVED_KEY = KeyObject('', 'unresolved')
CURVES = {'P-256': ec.SECP256R1, 'P-384': ec.SECP384R1, 'P-521': ec.SECP521R1}
CURVE_NAMES = {'secp256r1': 'P-256', 'secp384r1': 'P-384', 'secp521r1': 'P-521'}


def _decode(value, limit=1024):
    if not isinstance(value, str) or not value or len(value) > (limit * 4 + 2) // 3:
        raise ValueError('Unresolved key component')
    if not re.fullmatch(r'[A-Za-z0-9_-]+', value):
        raise ValueError('Noncanonical base64url')
    raw = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b'=').decode() != value:
        raise ValueError('Noncanonical base64url')
    return raw


def _integer(jwk, name):
    raw = _decode(jwk.get(name))
    if raw[0] == 0:
        raise ValueError('Noncanonical integer')
    return int.from_bytes(raw, 'big')


def _jwk_material(jwk):
    private = 'd' in jwk
    kind = 'private' if private else 'public'
    if jwk.get('kty') == 'RSA':
        if 'oth' in jwk:
            raise ValueError('Multiprime RSA is unresolved')
        n, e = _integer(jwk, 'n'), _integer(jwk, 'e')
        if not 2048 <= n.bit_length() <= 8192:
            raise ValueError('Unsupported RSA size')
        public = rsa.RSAPublicNumbers(e, n)
        if private:
            key = rsa.RSAPrivateNumbers(*(_integer(jwk, name) for name in ('p', 'q', 'd', 'dp', 'dq', 'qi')), public).private_key()
        else:
            key = public.public_key()
    elif jwk.get('kty') == 'EC':
        curve = jwk.get('crv')
        if not isinstance(curve, str) or curve not in CURVES:
            raise ValueError('Unsupported curve')
        curve = CURVES[curve]()
        size = (curve.key_size + 7) // 8
        coordinates = [_decode(jwk.get(name), size) for name in ('x', 'y')]
        if any(len(value) != size for value in coordinates):
            raise ValueError('Wrong coordinate length')
        public = ec.EllipticCurvePublicNumbers(*(int.from_bytes(value, 'big') for value in coordinates), curve)
        key = public.public_key()
        if private:
            scalar = _decode(jwk['d'], size)
            if len(scalar) != size:
                raise ValueError('Wrong scalar length')
            key = ec.derive_private_key(int.from_bytes(scalar, 'big'), curve)
            if key.public_key().public_numbers() != public:
                raise ValueError('Mismatched private/public key')
    elif jwk.get('kty') == 'OKP':
        curve = jwk.get('crv')
        if curve not in ('Ed25519', 'X25519'):
            raise ValueError('Unsupported OKP curve')
        public_type, private_type = ((ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey) if curve == 'Ed25519'
                                     else (x25519.X25519PublicKey, x25519.X25519PrivateKey))
        raw = _decode(jwk.get('x'), 32)
        key = public_type.from_public_bytes(raw)
        if private:
            key = private_type.from_private_bytes(_decode(jwk['d'], 32))
            if key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw) != raw:
                raise ValueError('Mismatched private/public key')
    else:
        raise ValueError('Unsupported key type')
    return key, kind


def _der_field(data, offset):
    """Read one bounded DER field; preserve the original SPKI algorithm OID."""
    if offset + 2 > len(data):
        raise ValueError('Truncated DER field')
    tag, size = data[offset], data[offset + 1]
    start = offset + 2
    if size & 0x80:
        count = size & 0x7f
        if not 1 <= count <= 4 or start + count > len(data) or data[start] == 0:
            raise ValueError('Invalid DER length')
        size = int.from_bytes(data[start:start + count], 'big')
        if size < 128:
            raise ValueError('Noncanonical DER length')
        start += count
    if start + size > len(data):
        raise ValueError('Truncated DER value')
    return tag, start, start + size


def _certificate_spki(der):
    # cryptography validates certificate structure, not chain or signature trust.
    cert = x509.load_der_x509_certificate(der)
    if cert.public_bytes(ser.Encoding.DER) != der:
        raise ValueError('Noncanonical certificate')
    tag, start, end = _der_field(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError('Invalid certificate sequence')
    tag, start, end = _der_field(der, start)
    if tag != 0x30:
        raise ValueError('Invalid certificate body')
    body = der[start:end]
    offset = 0
    if body and body[0] == 0xa0:
        offset = _der_field(body, offset)[2]  # Optional explicit version.
    for _ in range(5):  # Serial, signature, issuer, validity, subject.
        offset = _der_field(body, offset)[2]
    tag, spki_start, end = _der_field(body, offset)
    if tag != 0x30:
        raise ValueError('Invalid certificate SPKI')
    spki = body[offset:end]
    tag, algorithm_start, _ = _der_field(body, spki_start)
    if tag != 0x30:
        raise ValueError('Invalid SPKI algorithm')
    tag, oid_start, oid_end = _der_field(body, algorithm_start)
    # WebCrypto requires rsaEncryption, not restricted RSA-PSS subject keys.
    if tag != 0x06 or body[oid_start:oid_end] not in {
            bytes.fromhex('2a864886f70d010101'), bytes.fromhex('2a8648ce3d0201'),
            bytes.fromhex('2b6570'), bytes.fromhex('2b656e')}:
        raise ValueError('Unsupported SPKI algorithm')
    return spki


def _pem_material(value, method):
    if not isinstance(value, str) or len(value) > 16384:
        raise ValueError('Unresolved PEM')
    private = method == 'importPKCS8'
    label = 'CERTIFICATE' if method == 'importX509' else 'PRIVATE KEY' if private else 'PUBLIC KEY'
    match = re.fullmatch(r'-----BEGIN ' + label + r'-----\s+([A-Za-z0-9+/=\s]+)-----END ' + label + r'-----\s*', value)
    if not match:
        raise ValueError('Wrong PEM format')
    der = base64.b64decode(re.sub(r'\s', '', match.group(1)), validate=True)
    if method == 'importX509':
        der = _certificate_spki(der)
    key = ser.load_der_private_key(der, password=None) if private else ser.load_der_public_key(der)
    canonical = (key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()) if private
                 else key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo))
    if der != canonical:
        raise ValueError('Noncanonical or unsupported key encoding')
    return key, 'private' if private else 'public'


def _metadata(key, kind, algorithm, key_ops=None):
    curve = ''
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        if not 2048 <= key.key_size <= 8192 or algorithm not in ('RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512'):
            return UNRESOLVED_KEY
    elif isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        curve = CURVE_NAMES.get(key.curve.name, '')
        if not curve or not (algorithm.startswith('ES') or algorithm.startswith('ECDH-ES')):
            return UNRESOLVED_KEY
    elif isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        curve = 'X25519'
        if not algorithm.startswith('ECDH-ES'):
            return UNRESOLVED_KEY
    elif isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        curve = 'Ed25519'
        if algorithm not in ('EdDSA', 'Ed25519'):
            return UNRESOLVED_KEY
    else:
        return UNRESOLVED_KEY
    if generated_pair([algorithm, {'crv': curve} if curve else {}]) is None:
        return UNRESOLVED_KEY
    if algorithm.startswith('ECDH-ES'):
        defaults = ('deriveBits',) if kind == 'private' else ()
        allowed = ('deriveBits', 'deriveKey') if kind == 'private' else ()
    elif algorithm.startswith('RSA-OAEP'):
        defaults = allowed = ('decrypt', 'unwrapKey') if kind == 'private' else ('encrypt', 'wrapKey')
    else:
        defaults = allowed = ('sign',) if kind == 'private' else ('verify',)
    usages = tuple(sorted(key_ops)) if key_ops is not None else defaults
    if any(usage not in allowed for usage in usages) or (kind == 'private' and not usages):
        return UNRESOLVED_KEY
    return KeyObject(algorithm, kind, curve, usages)


def imported_key(method, arguments):
    """Return metadata or an explicit unresolved marker, never key material."""
    try:
        if not 1 <= len(arguments) <= 3 or (method != 'importJWK' and len(arguments) < 2):
            return UNRESOLVED_KEY
        options = arguments[2] if len(arguments) == 3 else {}
        if not isinstance(options, dict) or options.keys() - {'extractable'}:
            return UNRESOLVED_KEY
        if 'extractable' in options and type(options['extractable']) is not bool:
            return UNRESOLVED_KEY
        value = arguments[0]
        algorithm = arguments[1] if len(arguments) >= 2 else value.get('alg') if isinstance(value, dict) else None
        if method == 'importJWK':
            if not isinstance(value, dict):
                return UNRESOLVED_KEY
            if 'ext' in value and type(value['ext']) is not bool:
                return UNRESOLVED_KEY
            ops = value.get('key_ops')
            if 'key_ops' in value and (not isinstance(ops, list) or any(not isinstance(op, str) for op in ops) or len(set(ops)) != len(ops)):
                return UNRESOLVED_KEY
            if value.get('kty') == 'oct':
                return KeyObject('', 'secret', bits=len(_decode(value.get('k'), 4096)) * 8)
            key, kind = _jwk_material(value)
        else:
            key, kind = _pem_material(value, method)
            ops = None
        if not isinstance(algorithm, str):
            return UNRESOLVED_KEY
        return _metadata(key, kind, algorithm, ops)
    except (ValueError, TypeError, OverflowError, binascii.Error, UnsupportedAlgorithm):
        return UNRESOLVED_KEY
