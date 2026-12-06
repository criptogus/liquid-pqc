"""Shared, sequential state for the supported JOSE builders and their entry handles."""
from dataclasses import dataclass, field
from .jose_keys import KeyObject, compatible_key
from .jose_parameters import ByteLiteral, crit_options, valid_critical, valid_parameters, configuration_evidence
from .javascript_crypto import (JWT_SETTERS, RSA_SIGNATURES, EC_SIGNATURES,
                                RSA_ENCRYPTION, ECDH_ALGORITHMS)

GENERAL_METHODS = {'addSignature', 'addRecipient', 'done', 'setAdditionalAuthenticatedData', 'setKeyManagementParameters'}
SIGNING_ALGORITHMS = RSA_SIGNATURES | EC_SIGNATURES | {
    'HS256', 'HS384', 'HS512', 'EdDSA', 'Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87',
}
ENCRYPTION_ALGORITHMS = {'A128GCM', 'A192GCM', 'A256GCM', 'A128CBC-HS256', 'A192CBC-HS384', 'A256CBC-HS512'}
MANAGEMENT_ALGORITHMS = RSA_ENCRYPTION | ECDH_ALGORITHMS | {
    'dir', 'A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW',
    'PBES2-HS256+A128KW', 'PBES2-HS384+A192KW', 'PBES2-HS512+A256KW',
}

HEADER_METHODS = {'setProtectedHeader', 'setUnprotectedHeader', 'setSharedUnprotectedHeader'}


@dataclass(eq=False)
class JoseBuilder:
    kind: str
    headers: dict = field(default_factory=dict)
    valid: bool = True
    header_sources: dict = field(default_factory=dict)
    parent: object = field(default=None, repr=False)
    entries: list = field(default_factory=list, repr=False)
    options: dict = field(default_factory=dict)
    parameters: object = None
    key: object = None

    def remember(self, value):
        if isinstance(value, (dict, list, ByteLiteral, KeyObject)):
            if id(value) in self.header_sources:
                return
            self.header_sources[id(value)] = value
            for item in (value.values() if isinstance(value, dict) else value if isinstance(value, list) else []):
                self.remember(item)

    def evidence(self, index, terminal_options):
        entry = self.root().entries[index] if index is not None else self
        options = entry.options if index is not None else terminal_options
        return configuration_evidence({'parameters': entry.parameters, 'key': entry.key if isinstance(entry.key, KeyObject) else None}, options)

    def root(self):
        return self.parent if self.parent is not None else self

    def invalidate(self):
        self.valid = False
        self.root().valid = False

    def step(self, method, arguments):
        """Apply a method once and return its actual builder/handle result."""
        root = self.root()
        if root.kind in {'GeneralSign', 'GeneralEncrypt'}:
            add = 'addSignature' if root.kind == 'GeneralSign' else 'addRecipient'
            if method == add:
                options = arguments[1] if len(arguments) == 2 else {}
                if not 1 <= len(arguments) <= 2 or crit_options(options) is None:
                    self.invalidate()
                    return self
                child = JoseBuilder('Signature' if add == 'addSignature' else 'Recipient', parent=root, options=options)
                child.key = arguments[0]
                child.remember(child.key)
                child.remember(options)
                root.entries.append(child)
                return child
            if method == 'done':
                if self.parent is None or arguments:
                    self.invalidate()
                return root
            if method == 'setAdditionalAuthenticatedData' and self.kind == 'GeneralEncrypt' and len(arguments) == 1:
                return self
        self.configure(method, arguments)
        return self

    def configure(self, method, arguments):
        if not self.valid:
            return
        if method == 'setKeyManagementParameters':
            if (self.kind not in {'CompactEncrypt', 'FlattenedEncrypt', 'EncryptJWT', 'Recipient'} or
                    self.parameters is not None or len(arguments) != 1 or not isinstance(arguments[0], dict)):
                self.invalidate()
                return
            self.parameters = arguments[0]
            self.remember(self.parameters)
            return
        supported = {'setProtectedHeader'}
        if self.kind == 'GeneralSign':
            supported = set()
        elif self.kind == 'Recipient':
            supported = {'setUnprotectedHeader'}
        if self.kind in {'FlattenedSign', 'FlattenedEncrypt', 'Signature'}:
            supported.add('setUnprotectedHeader')
        if self.kind in {'FlattenedEncrypt', 'GeneralEncrypt'}:
            supported.add('setSharedUnprotectedHeader')
        if method in supported:
            if method in self.headers or len(arguments) != 1 or not isinstance(arguments[0], dict):
                self.invalidate()
                return
            header = arguments[0]
            if any(set(header) & set(previous) for previous in self.headers.values()):
                self.invalidate()  # JOSE header buckets must be disjoint, even for equal values.
                return
            self.remember(header)
            self.headers[method] = header.copy()
        elif not (self.kind in {'SignJWT', 'EncryptJWT'} and method in JWT_SETTERS):
            self.invalidate()

    def combined_header(self):
        if not self.valid:
            return None
        header = {key: value for bucket in self.headers.values() for key, value in bucket.items()}
        if not isinstance(header.get('alg'), str):
            return None
        if self.kind in {'EncryptJWT', 'CompactEncrypt', 'FlattenedEncrypt'} and not isinstance(header.get('enc'), str):
            return None
        return header

    def resolved_entries(self, escaped, terminal_options=None):
        """Preflight the entire operation before yielding any crypto evidence."""
        root = self.root()
        general = root.kind in {'GeneralSign', 'GeneralEncrypt'}
        if not general:
            if self.header_sources.keys() & escaped.keys():
                self.invalidate()
            header = self.combined_header()
            signing = self.kind in {'SignJWT', 'CompactSign', 'FlattenedSign'}
            if header is None or not valid_critical(self.headers, terminal_options, signing, self.kind in {'SignJWT', 'CompactSign'}):
                return []
            if not compatible_key(self.key, header, signing):
                return []
            if not signing and not valid_parameters(self.parameters, header, self.key):
                return []
            return [(None, self.headers, header)]
        if not root.valid or not root.entries or root.header_sources.keys() & escaped.keys():
            return []
        resolved = []
        for index, entry in enumerate(root.entries):
            if not entry.valid or entry.header_sources.keys() & escaped.keys():
                return []
            buckets = dict(root.headers, **entry.headers)
            header = {}
            for bucket in buckets.values():
                if header.keys() & bucket.keys():
                    return []
                header.update(bucket)
            if not isinstance(header.get('alg'), str):
                return []
            if not compatible_key(entry.key, header, root.kind == 'GeneralSign'):
                return []
            if root.kind == 'GeneralSign':
                if header['alg'] not in SIGNING_ALGORITHMS:
                    return []
            else:
                if not isinstance(header.get('enc'), str) or header['enc'] not in ENCRYPTION_ALGORITHMS:
                    return []
                if header['alg'] not in MANAGEMENT_ALGORITHMS:
                    return []
                if len(root.entries) > 1 and header['alg'] in {'dir', 'ECDH-ES'}:
                    return []
                if not valid_parameters(entry.parameters, header, entry.key):
                    return []
            if not valid_critical(buckets, entry.options, root.kind == 'GeneralSign'):
                return []
            resolved.append((index, buckets, header))
        if root.kind == 'GeneralEncrypt':
            if len({header['enc'] for _, _, header in resolved}) != 1:
                return []
        else:
            flags = {entry.headers.get('setProtectedHeader', {}).get('b64', True) for entry in root.entries}
            if len(flags) != 1:
                return []
        return resolved
