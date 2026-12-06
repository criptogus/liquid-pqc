"""Bounded static validation of JOSE options and raw key-management inputs."""
from dataclasses import dataclass
from .jose_keys import KeyObject


@dataclass(frozen=True)
class ByteLiteral:
    value: bytes


def contains_escaped(value, escaped):
    pending, seen = [value], set()
    while pending:
        item = pending.pop()
        if id(item) in escaped:
            return True
        if id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return False


def crit_options(options):
    if not isinstance(options, dict) or options.keys() - {'crit'}:
        return None
    crit = options.get('crit', {})
    if not isinstance(crit, dict) or any(not name or type(flag) is not bool for name, flag in crit.items()):
        return None
    return crit


def valid_critical(buckets, options, signing, compact=False):
    recognized = crit_options(options)
    if recognized is None:
        return False
    recognized = dict(recognized)
    if signing:
        recognized['b64'] = True  # The library default cannot be weakened by options.
    protected = buckets.get('setProtectedHeader', {})
    combined = {key: value for bucket in buckets.values() for key, value in bucket.items()}
    if 'crit' in combined and 'crit' not in protected:
        return False
    if 'crit' in protected:
        critical = protected['crit']
        if not isinstance(critical, list) or not critical or any(not isinstance(name, str) or not name for name in critical):
            return False
        if len(set(critical)) != len(critical):
            return False
        for name in critical:
            if name not in recognized or combined.get(name) is None:
                return False
            if recognized[name] and protected.get(name) is None:
                return False
    else:
        critical = []
    if signing:
        if 'b64' in combined and 'b64' not in protected:
            return False
        if 'b64' in protected and type(protected['b64']) is not bool:
            return False
        if protected.get('b64') is False and ('b64' not in critical or compact):
            return False
    return True


def valid_parameters(parameters, header, key=None):
    if parameters is None:
        return True
    if not isinstance(parameters, dict):
        return False
    algorithm = header.get('alg', '')
    if not isinstance(algorithm, str):
        return False
    if algorithm.startswith('ECDH-ES'):
        allowed, generated = {'apu', 'apv', 'epk'}, {'epk'}
        if 'epk' in parameters:
            ephemeral = parameters['epk']
            if not isinstance(ephemeral, KeyObject) or ephemeral.kind != 'private' or not ephemeral.algorithm.startswith('ECDH-ES'):
                return False
            if ephemeral.usages is not None and 'deriveBits' not in ephemeral.usages:
                return False
            if isinstance(key, KeyObject) and ephemeral.curve != key.curve:
                return False
        for name in {'apu', 'apv'} & parameters.keys():
            if not isinstance(parameters[name], ByteLiteral):
                return False
            generated.add(name)
        if 'apu' in parameters and 'apv' in parameters and parameters['apu'] == parameters['apv']:
            return False
        # Header party-info mixed with raw inputs is deliberately unresolved.
        if header.keys() & {'apu', 'apv'}:
            return False
    elif algorithm.startswith('PBES2-'):
        allowed, generated = {'p2c', 'p2s'}, {'p2c', 'p2s'}
        if 'p2c' in parameters:
            count = parameters['p2c']
            if type(count) not in {int, float} or not 0 < count <= 9007199254740991 or count != int(count):
                return False
        if 'p2s' in parameters and (not isinstance(parameters['p2s'], ByteLiteral) or len(parameters['p2s'].value) < 8):
            return False
    elif algorithm in {'A128GCMKW', 'A192GCMKW', 'A256GCMKW'}:
        allowed, generated = {'iv'}, {'iv', 'tag'}
        if 'iv' in parameters and (not isinstance(parameters['iv'], ByteLiteral) or len(parameters['iv'].value) != 12):
            return False
    else:
        allowed, generated = set(), set()
    # Parameters are not JOSE headers and never select alg/enc/crit themselves.
    return not (parameters.keys() - allowed or header.keys() & generated)


def configuration_evidence(parameters, options):
    """Stable evidence without runtime object identities or raw byte material."""
    import hashlib
    def stable(value):
        if isinstance(value, KeyObject):
            return ('key', value.algorithm, value.kind, value.curve, value.usages, value.bits)
        if isinstance(value, ByteLiteral):
            return ('bytes', len(value.value), hashlib.sha256(value.value).hexdigest())
        if isinstance(value, dict):
            return tuple((key, stable(item)) for key, item in sorted(value.items()))
        if isinstance(value, list):
            return tuple(stable(item) for item in value)
        return value
    return stable(parameters), stable(options)
