"""Metadata for statically resolved JOSE-generated keys; never key material."""
from __future__ import annotations
from dataclasses import dataclass


@dataclass(frozen=True)
class KeyObject:
    algorithm: str
    kind: str
    curve: str = ''
    usages: tuple | None = None
    bits: int = 0


def generated_pair(arguments):
    if not 1 <= len(arguments) <= 2:
        return None
    algorithm = arguments[0]
    options = arguments[1] if len(arguments) == 2 else {}
    if not isinstance(algorithm, str) or not isinstance(options, dict):
        return None
    if options.keys() - {'crv', 'modulusLength', 'extractable'}:
        return None
    if 'extractable' in options and type(options['extractable']) is not bool:
        return None
    curve = ''
    if algorithm in {'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW'}:
        curve = options.get('crv', 'P-256')
        if curve not in ('P-256', 'P-384', 'P-521', 'X25519'):
            return None
    elif algorithm in {'ES256', 'ES384', 'ES512', 'EdDSA', 'Ed25519'}:
        curve = {'ES256': 'P-256', 'ES384': 'P-384', 'ES512': 'P-521', 'EdDSA': 'Ed25519', 'Ed25519': 'Ed25519'}[algorithm]
        if options.get('crv', curve) != curve:
            return None
    elif algorithm in {'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512'}:
        size = options.get('modulusLength', 2048)
        if type(size) not in {int, float} or size < 2048 or size != int(size):
            return None
    else:
        return None
    return {name + 'Key': KeyObject(algorithm, name, curve) for name in ('public', 'private')}


def compatible_key(key, header, signing):
    # External keys retain the existing explicit-header analysis. Only resolved
    # metadata can establish an incompatibility; it never supplies missing alg.
    if not isinstance(key, KeyObject):
        return True
    algorithm = header.get('alg', '')
    if key.kind == 'secret':
        if signing:
            return algorithm in {'HS256', 'HS384', 'HS512'} and key.bits >= int(algorithm[2:])
        sizes = {'A128GCM': 128, 'A192GCM': 192, 'A256GCM': 256, 'A128CBC-HS256': 256, 'A192CBC-HS384': 384, 'A256CBC-HS512': 512}
        if algorithm == 'dir':
            return key.bits == sizes.get(header.get('enc'))
        if algorithm in {'A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW'}:
            return key.bits == int(algorithm[1:4])
        return algorithm in {'PBES2-HS256+A128KW', 'PBES2-HS384+A192KW', 'PBES2-HS512+A256KW'} and key.bits > 0
    if key.usages is not None and signing and 'sign' not in key.usages:
        return False
    if key.usages is not None and algorithm.startswith('RSA-OAEP') and 'encrypt' not in key.usages:
        return False
    if key.kind != ('private' if signing else 'public'):
        return False
    if algorithm.startswith('ECDH-ES'):
        return key.algorithm.startswith('ECDH-ES')
    return key.algorithm == algorithm
