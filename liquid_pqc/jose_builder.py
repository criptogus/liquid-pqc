"""Shared, sequential state for the supported single-recipient JOSE builders."""
from dataclasses import dataclass, field
from .javascript_crypto import JWT_SETTERS

HEADER_METHODS = {'setProtectedHeader', 'setUnprotectedHeader', 'setSharedUnprotectedHeader'}


@dataclass
class JoseBuilder:
    kind: str
    headers: dict = field(default_factory=dict)
    valid: bool = True
    header_sources: dict = field(default_factory=dict)

    def configure(self, method, arguments):
        if not self.valid:
            return
        supported = {'setProtectedHeader'}
        if self.kind in {'FlattenedSign', 'FlattenedEncrypt'}:
            supported.add('setUnprotectedHeader')
        if self.kind == 'FlattenedEncrypt':
            supported.add('setSharedUnprotectedHeader')
        if method in supported:
            if method in self.headers or len(arguments) != 1 or not isinstance(arguments[0], dict):
                self.valid = False
                return
            header = arguments[0]
            if any(set(header) & set(previous) for previous in self.headers.values()):
                self.valid = False  # JOSE header buckets must be disjoint, even for equal values.
                return
            self.header_sources[id(header)] = header
            self.headers[method] = header.copy()
        elif not (self.kind in {'SignJWT', 'EncryptJWT'} and method in JWT_SETTERS):
            self.valid = False

    def combined_header(self):
        if not self.valid:
            return None
        header = {key: value for bucket in self.headers.values() for key, value in bucket.items()}
        if not isinstance(header.get('alg'), str):
            return None
        if self.kind in {'EncryptJWT', 'CompactEncrypt', 'FlattenedEncrypt'} and not isinstance(header.get('enc'), str):
            return None
        return header
