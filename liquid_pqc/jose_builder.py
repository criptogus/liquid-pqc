"""Shared, sequential state for the supported JOSE builders and their entry handles."""
from dataclasses import dataclass, field
from .javascript_crypto import (JWT_SETTERS, RSA_SIGNATURES, EC_SIGNATURES,
                                RSA_ENCRYPTION, ECDH_ALGORITHMS)

GENERAL_METHODS = {'addSignature', 'addRecipient', 'done', 'setAdditionalAuthenticatedData'}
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
                # Optional nonempty/dynamic options can alter critical-header handling.
                if not 1 <= len(arguments) <= 2 or (len(arguments) == 2 and arguments[1] != {}):
                    self.invalidate()
                    return self
                child = JoseBuilder('Signature' if add == 'addSignature' else 'Recipient', parent=root)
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
            self.header_sources[id(header)] = header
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

    def resolved_entries(self, escaped):
        """Preflight the entire operation before yielding any crypto evidence."""
        root = self.root()
        general = root.kind in {'GeneralSign', 'GeneralEncrypt'}
        if not general:
            if self.header_sources.keys() & escaped.keys():
                self.invalidate()
            header = self.combined_header()
            return [(None, self.headers, header)] if header is not None else []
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
            if root.kind == 'GeneralSign':
                if header['alg'] not in SIGNING_ALGORITHMS:
                    return []
                protected = entry.headers.get('setProtectedHeader', {})
                unprotected = entry.headers.get('setUnprotectedHeader', {})
                if 'crit' in unprotected or 'b64' in unprotected:
                    return []
                if type(protected.get('b64', True)) is not bool:
                    return []
                if 'crit' in protected and (protected['crit'] != ['b64'] or 'b64' not in protected):
                    return []
                if protected.get('b64') is False and protected.get('crit') != ['b64']:
                    return []
            else:
                if not isinstance(header.get('enc'), str) or header['enc'] not in ENCRYPTION_ALGORITHMS:
                    return []
                if header['alg'] not in MANAGEMENT_ALGORITHMS:
                    return []
                if len(root.entries) > 1 and header['alg'] in {'dir', 'ECDH-ES'}:
                    return []
                if 'crit' in header:
                    return []  # Custom critical encryption parameters are not modeled.
            resolved.append((index, buckets, header))
        if root.kind == 'GeneralEncrypt':
            if len({header['enc'] for _, _, header in resolved}) != 1:
                return []
        else:
            flags = {entry.headers.get('setProtectedHeader', {}).get('b64', True) for entry in root.entries}
            if len(flags) != 1:
                return []
        return resolved
