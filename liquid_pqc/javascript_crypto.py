"""Operation-specific WebCrypto and JOSE algorithm policies.

These helpers consume resolved literal arguments, never source text or runtime code.
"""
from .jose_parameters import crit_options
from .jose_imports import UNRESOLVED_KEY

RSA_SIGNATURES = {'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'}
EC_SIGNATURES = {'ES256', 'ES384', 'ES512', 'ES256K'}
RSA_ENCRYPTION = {'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512', 'RSA1_5'}
ECDH_ALGORITHMS = {'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW'}
AES128_CONTENT = {'A128GCM', 'A128CBC-HS256'}
AES128_MANAGEMENT = {'A128KW', 'A128GCMKW', 'PBES2-HS256+A128KW'}
JOSE_BUILDERS = {'SignJWT', 'CompactSign', 'FlattenedSign', 'EncryptJWT', 'CompactEncrypt', 'FlattenedEncrypt', 'GeneralSign', 'GeneralEncrypt'}
JWT_SETTERS = {'setIssuer', 'setSubject', 'setAudience', 'setJti', 'setNotBefore',
               'setExpirationTime', 'setIssuedAt'}
JOSE_SUBPATHS = {
    'jwt/sign', 'jwt/encrypt', 'jwt/verify', 'jwt/decrypt',
    'jws/compact/sign', 'jws/flattened/sign', 'jws/compact/verify',
    'jws/flattened/verify', 'jws/general/verify', 'jws/general/sign',
    'jwe/compact/encrypt', 'jwe/flattened/encrypt', 'jwe/compact/decrypt',
    'jwe/flattened/decrypt', 'jwe/general/decrypt', 'jwe/general/encrypt',
    'key/generate/keypair', 'key/generate/secret', 'key/import',
}


def jose_algorithm(value, context):
    if not isinstance(value, str):
        return None
    if context == 'signature':
        if value in RSA_SIGNATURES:
            return 'RSA-SIGN'
        if value in EC_SIGNATURES:
            return 'ECDSA-SIGN'
    elif context == 'management':
        if value in RSA_ENCRYPTION:
            return 'RSA-ENCRYPT'
        if value in ECDH_ALGORITHMS:
            return 'ECDH'
        if value in AES128_MANAGEMENT:
            return 'AES-128'
    elif context == 'content' and value in AES128_CONTENT:
        return 'AES-128'
    elif context == 'keypair':
        if value in RSA_SIGNATURES | RSA_ENCRYPTION:
            return 'RSA-KEYGEN'
        if value in EC_SIGNATURES:
            return 'ECDSA-SIGN'
        if value in ECDH_ALGORITHMS:
            return 'ECDH'
    elif context == 'secret' and value in AES128_CONTENT | {'A128KW', 'A128GCMKW'}:
        return 'AES-128'
    elif context == 'import':
        return (jose_algorithm(value, 'signature') or jose_algorithm(value, 'management') or
                jose_algorithm(value, 'content'))
    return None


def jose_calls(api, values, key_metadata=None):
    """Yield rule and resolved algorithm evidence for supported function calls."""
    if not api or not api.startswith('jose.'):
        return
    method = api[5:]
    if method in {'generateKeyPair', 'generateSecret'} and values:
        context = 'keypair' if method == 'generateKeyPair' else 'secret'
        rule = jose_algorithm(values[0], context)
        if rule:
            yield rule, values[0]
    elif method in {'importSPKI', 'importPKCS8', 'importX509', 'importJWK'}:
        def known(value):
            if isinstance(value, dict):
                return all(known(item) for item in value.values())
            if isinstance(value, list):
                return all(known(item) for item in value)
            return value is not None
        if key_metadata == UNRESOLVED_KEY and all(known(value) for value in values):
            return  # Fully literal malformed/unsupported imports are not crypto evidence.
        algorithm = values[1] if len(values) >= 2 else (values[0].get('alg') if values and isinstance(values[0], dict) and method == 'importJWK' else None)
        rule = jose_algorithm(algorithm, 'import')
        if method == 'importJWK' and values and isinstance(values[0], dict) and values[0].get('kty') == 'oct':
            return  # jose returns symmetric bytes without using the algorithm.
        if method != 'importJWK' and rule == 'AES-128':
            return  # PEM import APIs accept asymmetric keys only.
        if rule:
            yield rule, algorithm
    elif len(values) >= 3 and isinstance(values[2], dict):
        options = values[2]
        if 'crit' in options and crit_options({'crit': options['crit']}) is None:
            return
        if method in {'jwtVerify', 'compactVerify', 'flattenedVerify', 'generalVerify'}:
            fields = [('algorithms', 'signature')]
        elif method in {'jwtDecrypt', 'compactDecrypt', 'flattenedDecrypt', 'generalDecrypt'}:
            fields = [('keyManagementAlgorithms', 'management'), ('contentEncryptionAlgorithms', 'content')]
        else:
            return
        for key, context in fields:
            algorithms = options.get(key)
            if isinstance(algorithms, list):
                for algorithm in algorithms:
                    rule = jose_algorithm(algorithm, context)
                    if rule:
                        yield rule, (key, algorithm, sorted(options.get('crit', {}).items()))


def algorithm_name(value):
    name = value.get('name') if isinstance(value, dict) else value
    return name.lower() if isinstance(name, str) else ''


def webcrypto_calls(method, values):
    # Positions differ by operation: do not search arbitrary argument objects.
    positions = {
        'digest': [(0, 'digest')], 'generateKey': [(0, 'generate')],
        'importKey': [(2, 'import')], 'sign': [(0, 'signature')],
        'verify': [(0, 'signature')], 'encrypt': [(0, 'encryption')],
        'decrypt': [(0, 'encryption')], 'wrapKey': [(3, 'encryption')],
        'unwrapKey': [(3, 'encryption'), (4, 'import')],
        'deriveBits': [(0, 'derive')], 'deriveKey': [(0, 'derive'), (2, 'derived')],
    }
    for index, context in positions.get(method, []):
        if index >= len(values):
            continue
        value = values[index]
        name = algorithm_name(value)
        rule = None
        if context == 'digest' and name == 'sha-1':
            rule = 'WEAK-HASH'
        elif name in {'rsa-pss', 'rsassa-pkcs1-v1_5', 'rsa-oaep'}:
            if context == 'generate':
                rule = 'RSA-KEYGEN'
            elif name == 'rsa-oaep' and context in {'encryption', 'import'}:
                rule = 'RSA-ENCRYPT'
            elif name != 'rsa-oaep' and context in {'signature', 'import'}:
                rule = 'RSA-SIGN'
        elif name in {'ecdh', 'x25519', 'x448'} and context in {'generate', 'import', 'derive'}:
            rule = 'ECDH'
        elif name == 'ecdsa' and context in {'generate', 'import', 'signature'}:
            rule = 'ECDSA-SIGN'
        elif name in {'aes-gcm', 'aes-cbc', 'aes-ctr', 'aes-kw'} and context in {'generate', 'derived'}:
            if isinstance(value, dict) and value.get('length') == 128:
                rule = 'AES-128'
        if rule:
            yield rule, (context, value)
        # Hash parameters only count where the API actually consumes them.
        hashed_key = context in {'generate', 'import'} and name in {'hmac', 'rsa-pss', 'rsassa-pkcs1-v1_5', 'rsa-oaep'}
        hashed_operation = (context == 'signature' and name == 'ecdsa') or (context == 'derive' and name in {'hkdf', 'pbkdf2'})
        if (hashed_key or hashed_operation) and isinstance(value, dict) and algorithm_name(value.get('hash')) == 'sha-1':
            yield 'WEAK-HASH', (context, value)
