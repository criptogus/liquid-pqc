"""Bounded, import-aware JS/TS syntax analysis without executing inspected code.

Tree-sitter supplies syntax trees; only resolved calls and literal private keys
produce observations. Dynamic bindings deliberately remain unresolved.
"""
from __future__ import annotations

import re
import hashlib
from tree_sitter import Language, Parser
import tree_sitter_javascript
import tree_sitter_typescript
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from .python_scan import Observation, PEM
from .jose_parameters import ByteLiteral, contains_escaped
from .jose_keys import KeyObject, generated_pair
from .jose_imports import IMPORT_METHODS, UNRESOLVED_KEY, imported_key
from .jose_builder import JoseBuilder, HEADER_METHODS, GENERAL_METHODS
from .javascript_crypto import (JOSE_BUILDERS, JOSE_SUBPATHS, JWT_SETTERS,
                                jose_algorithm, jose_calls, webcrypto_calls)

JAVASCRIPT_ANALYSIS_VERSION = 'javascript-typescript-ast-v8'
JAVASCRIPT_EXTENSIONS = {'.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts'}
PARSER_PROFILE = {'tree-sitter': '0.23.2', 'javascript': '0.23.1', 'typescript': '0.23.2'}
MODULES = {'crypto': 'crypto', 'node:crypto': 'crypto', 'jsonwebtoken': 'jsonwebtoken', 'jose': 'jose'}
MODULES.update({'jose/' + path: 'jose' for path in JOSE_SUBPATHS})
FUNCTIONS = {'function_declaration', 'function_expression', 'generator_function',
             'generator_function_declaration', 'arrow_function', 'method_definition'}
AMBIGUOUS_FLOW = {'if_statement', 'switch_statement', 'for_statement', 'for_in_statement',
                  'while_statement', 'do_statement', 'try_statement', 'ternary_expression'}

SCOPES = FUNCTIONS | {'statement_block', 'catch_clause', 'for_statement', 'for_in_statement', 'class_body', 'class', 'class_declaration'}


def field(node, name):
    return node.child_by_field_name(name) if node else None


def text(node):
    return node.text.decode('utf-8') if node else ''


def children(node):
    return [c for c in node.named_children if c.type != 'comment'] if node else []


def walk(node):
    # Iterative traversal also handles deeply nested or untrusted source trees.
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(children(current)))


def string_value(node):
    if not node or node.type not in {'string', 'template_string'}:
        return None
    if any(c.type == 'template_substitution' for c in children(node)):
        return None
    raw = text(node)[1:-1]
    escapes = {'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f', 'v': '\v', '0': '\0'}
    def decode(match):
        value = match.group()[1:]
        if value.startswith('u{'):
            return chr(int(value[2:-1], 16))
        if value.startswith(('u', 'x')):
            return chr(int(value[1:], 16))
        if value in ('\n', '\r\n', '\r'):
            return ''
        return escapes.get(value, value)
    try:
        return re.sub(r'\\(?:u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|\r\n|[\s\S])', decode, raw)
    except (ValueError, OverflowError):
        return None


def pattern_names(node):
    if not node:
        return []
    if node.type in {'identifier', 'shorthand_property_identifier_pattern'}:
        return [text(node)]
    if node.type in {'required_parameter', 'optional_parameter'}:
        return pattern_names(field(node, 'pattern'))
    if node.type in {'pair_pattern', 'assignment_pattern', 'object_assignment_pattern'}:
        return pattern_names(field(node, 'value') or field(node, 'left'))
    return [name for child in children(node) if child.type != 'type_annotation'
            for name in pattern_names(child)]


def canonical(node):
    """Ignore source positions, whitespace and comments in baseline evidence."""
    literal = string_value(node)
    if literal is not None:
        return ('string', literal)
    return (node.type, tuple(canonical(c) for c in node.children if c.type != 'comment')) if node.children else (node.type, text(node))


class Analyzer:
    def __init__(self):
        self.bindings = {'require': 'require', 'crypto': 'webcrypto',
                         'globalThis': 'global', 'window': 'global', 'self': 'global',
                         'Uint8Array': 'global.Uint8Array', 'TextEncoder': 'global.TextEncoder'}
        self.constants = {}
        self.observations = []
        self.invalid = set()
        self.builders = {}
        self.builder_invalid = set()
        self.builder_values = {}
        self.escaped_literals = {}
        self.key_values = {}
        self.import_lines = set()

    def resolve(self, node):
        if not node:
            return None
        if node.type == 'identifier':
            qualified = self.bindings.get(text(node))
            return {'crypto.webcrypto': 'webcrypto', 'crypto.subtle': 'webcrypto.subtle',
                    'global.crypto': 'webcrypto'}.get(qualified, qualified)
        if node.type in {'as_expression', 'satisfies_expression', 'non_null_expression', 'parenthesized_expression'}:
            return self.resolve(children(node)[0])
        if node.type == 'member_expression':
            parent = self.resolve(field(node, 'object'))
            qualified = parent + '.' + text(field(node, 'property')) if parent else None
            return {'global.crypto': 'webcrypto', 'crypto.webcrypto': 'webcrypto',
                    'crypto.subtle': 'webcrypto.subtle'}.get(qualified, qualified)
        if node.type == 'call_expression' and self.resolve(field(node, 'function')) == 'require':
            args = children(field(node, 'arguments'))
            return MODULES.get(string_value(args[0])) if len(args) == 1 else None
        return None

    def literal(self, node):
        if not node:
            return None
        if node.type == 'await_expression':
            return self.key_values.get(node.id)
        if node.type == 'identifier':
            value = self.constants.get(text(node))
            return None if contains_escaped(value, self.escaped_literals) else value
        if node.type in {'as_expression', 'satisfies_expression', 'non_null_expression', 'parenthesized_expression'}:
            return self.literal(children(node)[0])
        if node.type == 'member_expression':
            parent = self.literal(field(node, 'object'))
            return parent.get(text(field(node, 'property'))) if isinstance(parent, dict) else None
        if node.type == 'new_expression' and self.resolve(field(node, 'constructor')) == 'global.Uint8Array':
            args = children(field(node, 'arguments'))
            value = self.literal(args[0]) if len(args) == 1 else 0 if not args else None
            if type(value) in {int, float} and 0 <= value <= 4096 and value == int(value):
                return ByteLiteral(bytes(int(value)))
            if isinstance(value, list) and len(value) <= 4096 and all(type(v) in {int, float} and 0 <= v <= 255 and v == int(v) for v in value):
                return ByteLiteral(bytes(int(v) for v in value))
            return None
        if node.type == 'call_expression':
            if node.id in self.key_values:
                return UNRESOLVED_KEY  # Import promises are not CryptoKeys until awaited.
            function = field(node, 'function')
            receiver = field(function, 'object')
            args = children(field(node, 'arguments'))
            if (function and function.type == 'member_expression' and text(field(function, 'property')) == 'encode' and
                    receiver and receiver.type == 'new_expression' and self.resolve(field(receiver, 'constructor')) == 'global.TextEncoder' and
                    not children(field(receiver, 'arguments')) and len(args) == 1):
                value = self.literal(args[0])
                if isinstance(value, str) and not any(0xD800 <= ord(char) <= 0xDFFF for char in value):
                    encoded = value.encode('utf-8', errors='replace')
                    return ByteLiteral(encoded) if len(encoded) <= 4096 else None
        if node.type in {'true', 'false'}:
            return node.type == 'true'
        if node.type == 'number':
            raw = text(node).replace('_', '')
            try:
                return int(raw, 0) if raw.lower().startswith(('0x', '0o', '0b')) else float(raw)
            except ValueError:
                return None
        if node.type == 'array':
            expect_value = True
            for child in node.children:
                if child.type in {'[', ']', 'comment'}:
                    continue
                if child.type == ',':
                    if expect_value:
                        return None  # Array holes are not literal values.
                    expect_value = True
                else:
                    expect_value = False
            return [self.literal(c) for c in children(node)]
        if node.type == 'object':
            result = {}
            for pair in children(node):
                if pair.type == 'shorthand_property_identifier':
                    result[text(pair)] = self.constants.get(text(pair))
                    continue
                if pair.type != 'pair':
                    return None  # Spreads and methods are not resolved.
                key = field(pair, 'key')
                if key.type not in {'property_identifier', 'string', 'number'}:
                    return None  # A computed key could overwrite a known property.
                name = string_value(key) or text(key)
                if name == '__proto__':
                    return None
                result[name] = self.literal(field(pair, 'value'))
            return result
        return string_value(node)

    def bind(self, name, api=None, value=None):
        if name not in self.invalid:
            self.bindings[name] = api
            self.constants[name] = value
            self.builders.pop(name, None)

    def prepare(self, node, function_scope=False):
        """Predeclare lexical names and invalidate writes conservatively.

        A write anywhere in this scope prevents inference for that binding, even
        before the write. This avoids treating conditional mutations as constants.
        """
        pending = list(children(node))
        while pending:
            child = pending.pop()
            if child.type in {'function_declaration', 'generator_function_declaration', 'class_declaration',
                              'internal_module', 'enum_declaration'}:
                self.bind(text(field(child, 'name')))
            if child.type == 'variable_declarator':
                for name in pattern_names(field(child, 'name')):
                    self.bind(name)
            if child.type in SCOPES:
                continue
            pending.extend(children(child))
        # var declarations are function-scoped even inside nested blocks.
        if function_scope:
            pending = list(children(node))
            while pending:
                child = pending.pop()
                if child.type in FUNCTIONS:
                    continue
                if child.type == 'variable_declaration':
                    for declaration in children(child):
                        for name in pattern_names(field(declaration, 'name')):
                            self.bind(name)
                pending.extend(children(child))
        aliases = []
        for child in walk(node):
            if child.type == 'variable_declarator':
                name, value = field(child, 'name'), field(child, 'value')
                if name and value and name.type == value.type == 'identifier':
                    aliases.append((text(name), text(value)))
            if child.type == 'call_expression':
                function = field(child, 'function')
                if function and function.type == 'member_expression':
                    receiver = field(function, 'object')
                    if receiver.type == 'identifier' and text(field(function, 'property')) not in {'sign', 'encrypt'} | HEADER_METHODS | JWT_SETTERS | GENERAL_METHODS:
                        self.builder_invalid.add(text(receiver))
            loop_write = child.type == 'for_in_statement' and not any(c.type in {'let', 'const'} for c in child.children)
            if loop_write or child.type in {'assignment_expression', 'augmented_assignment_expression', 'update_expression'}:
                target = field(child, 'left') or field(child, 'argument')
                while target and target.type in {'member_expression', 'subscript_expression'}:
                    target = field(target, 'object')
                for name in pattern_names(target):
                    self.invalid.add(name)
                    if name in {'crypto', 'globalThis', 'window', 'self', 'Uint8Array', 'TextEncoder'}:
                        self.invalid.update({'crypto', 'globalThis', 'window', 'self', 'Uint8Array', 'TextEncoder'})
                    self.bindings[name] = None
                    self.constants[name] = None

        # Direct const aliases share objects; a write invalidates both names.
        for invalid in (self.invalid, self.builder_invalid):
            changed = True
            while changed:
                changed = False
                for left, right in aliases:
                    if (left in invalid or right in invalid) and not {left, right} <= invalid:
                        invalid.update((left, right)); changed = True
        for name in self.invalid:
            self.bindings[name] = None
            self.constants[name] = None
            self.builders.pop(name, None)

    def builder(self, node):
        """Read already evaluated state; never replay fluent setters."""
        if not node:
            return None
        if node.type == 'identifier':
            return self.builders.get(text(node)) if text(node) not in self.builder_invalid else None
        if node.type in {'as_expression', 'satisfies_expression', 'non_null_expression', 'parenthesized_expression'}:
            return self.builder(children(node)[0])
        return self.builder_values.get(node.id)

    def invalidate_builders(self, node):
        """Escapes and ambiguous execution invalidate every alias of an object."""
        for child in walk(node):
            if child.type in {'identifier', 'shorthand_property_identifier'}:
                state = self.builders.get(text(child))
                if state:
                    state.invalidate()

    def import_names(self, node):
        source = MODULES.get(string_value(field(node, 'source')))
        if any(c.type == 'type' for c in node.children):
            return
        clause = next((c for c in children(node) if c.type == 'import_clause'), None)
        for child in children(clause):
            if child.type == 'identifier':
                self.bind(text(child), source if source != 'jose' else None)
            elif child.type == 'namespace_import':
                self.bind(text(children(child)[-1]), source)
            elif child.type == 'named_imports':
                for spec in children(child):
                    if any(c.type == 'type' for c in spec.children):
                        continue
                    name = text(field(spec, 'name'))
                    imported = None
                    if source:
                        imported = source + '.' + name if name != 'default' else (source if source != 'jose' else None)
                    self.bind(text(field(spec, 'alias')) or name, imported)

    def emit(self, rule, node, api, detail=None, location=None):
        source_digest = hashlib.sha256(repr(canonical(node)).encode('utf-8')).hexdigest()
        self.observations.append(Observation(rule, (location or node).start_point.row + 1,
                                             repr((api, detail, source_digest))))

    def call(self, node):
        api = self.resolve(field(node, 'function'))
        args = children(field(node, 'arguments'))
        values = [self.literal(arg) for arg in args]
        if api in {'jose.' + method for method in IMPORT_METHODS}:
            self.key_values[node.id] = imported_key(api[5:], values)
            self.import_lines.update(range(node.start_point.row + 1, node.end_point.row + 2))
        for argument in args:
            self.invalidate_builders(argument)
        if api and api.startswith('webcrypto.subtle.'):
            for rule, detail in webcrypto_calls(api.removeprefix('webcrypto.subtle.'), values):
                self.emit(rule, node, api, detail)
        for rule, detail in jose_calls(api, values, self.key_values.get(node.id)):
            self.emit(rule, node, api, detail)
        function = field(node, 'function')
        if function and function.type == 'member_expression':
            state = self.builder(field(function, 'object'))
            method = text(field(function, 'property'))
            if state:
                root = state.root()
                signing = root.kind in {'SignJWT', 'CompactSign', 'FlattenedSign', 'GeneralSign'}
                terminal = 'sign' if signing else 'encrypt'
                general = root.kind in {'GeneralSign', 'GeneralEncrypt'}
                if any(arg.type == 'spread_element' for arg in args):
                    state.invalidate()
                if method == terminal:
                    terminal_options = values[1] if len(values) == 2 else {} if len(values) == 1 or general else None
                    if not general:
                        state.key = values[0] if values else None
                    entries = state.resolved_entries(self.escaped_literals, terminal_options)
                    if (general and not args) or (not general and args):
                        fields = [('alg', 'signature')] if signing else [('alg', 'management'), ('enc', 'content')]
                        for index, buckets, header in entries:
                            for key, context in fields:
                                rule = jose_algorithm(header.get(key), context)
                                if rule:
                                    detail = (key, header.get(key), next(bucket for bucket, values in buckets.items() if key in values))
                                    detail = (detail, state.evidence(index, terminal_options))
                                    if general:
                                        detail = (index, detail)
                                    self.emit(rule, node, 'jose.' + root.kind + '.' + method,
                                              detail, field(function, 'property'))
                else:
                    self.builder_values[node.id] = state.step(method, values)
        if api is None and not (function and function.type == 'member_expression' and self.builder(field(function, 'object'))):
            pending = list(values)
            while pending:
                value = pending.pop()
                if isinstance(value, (dict, list, ByteLiteral, KeyObject)) and id(value) not in self.escaped_literals:
                    self.escaped_literals[id(value)] = value
                    if isinstance(value, dict):
                        pending.extend(value.values())
                    elif isinstance(value, list):
                        pending.extend(value)
                    for builder in self.builders.values():
                        if id(value) in builder.header_sources:
                            builder.invalidate()
            if function and function.type == 'subscript_expression':
                self.invalidate_builders(field(function, 'object'))
        first = values[0] if values else None
        algorithm = first.lower() if isinstance(first, str) else ''
        rule = None
        if api == 'crypto.createHash' and algorithm in {'md5', 'sha1', 'sha-1'}:
            rule = 'WEAK-HASH'
        elif api in {'crypto.generateKeyPair', 'crypto.generateKeyPairSync'} and algorithm in {'rsa', 'rsa-pss'}:
            rule = 'RSA-KEYGEN'
        elif api in {'crypto.publicEncrypt', 'crypto.privateDecrypt'}:
            rule = 'RSA-ENCRYPT'
        elif api in {'crypto.createECDH', 'crypto.createDiffieHellman', 'crypto.getDiffieHellman'}:
            rule = 'ECDH'
        elif api in {'crypto.createCipheriv', 'crypto.createDecipheriv'} and algorithm.startswith('aes-128-'):
            rule = 'AES-128'
        if rule:
            self.emit(rule, node, api, first)
        if api in {'jsonwebtoken.sign', 'jsonwebtoken.verify'} and len(args) >= 3:
            options = self.literal(args[2])
            if isinstance(options, dict):
                algorithms = options.get('algorithms', []) if api.endswith('.verify') else [options.get('algorithm')]
                if isinstance(algorithms, list):
                    for alg in algorithms:
                        if not isinstance(alg, str):
                            continue
                        if alg in {'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'}:
                            self.emit('RSA-SIGN', node, api, alg)
                        elif alg in {'ES256', 'ES384', 'ES512', 'ES256K'}:
                            self.emit('ECDSA-SIGN', node, api, alg)

    def visit(self, node):
        ambiguous = node.type in AMBIGUOUS_FLOW or (node.type == 'binary_expression' and
                    any(c.type in {'&&', '||', '??'} for c in node.children))
        if ambiguous:
            self.invalidate_builders(node)
        if node.type in {'assignment_expression', 'augmented_assignment_expression'}:
            right = field(node, 'right')
            if right:
                self.invalidate_builders(right)
        if node.type in FUNCTIONS | {'class', 'class_declaration'}:
            self.invalidate_builders(node)
        if node.type in SCOPES or node.type == 'program':
            old = self.bindings, self.constants, self.invalid, self.builders, self.builder_invalid
            self.bindings, self.constants, self.invalid = self.bindings.copy(), self.constants.copy(), self.invalid.copy()
            self.builders, self.builder_invalid = self.builders.copy(), self.builder_invalid.copy()
            if node.type in FUNCTIONS | {'class', 'class_declaration'}:
                self.builders = {}  # Captured builder execution order is not inferred.
            self.prepare(node, node.type in FUNCTIONS or node.type == 'program')
            if node.type in FUNCTIONS | {'catch_clause', 'for_in_statement', 'class', 'class_declaration'}:
                parameters = field(node, 'parameters') or field(node, 'parameter')
                if node.type == 'for_in_statement':
                    parameters = field(node, 'left')
                for name in pattern_names(parameters):
                    self.bindings[name] = None
                    self.constants[name] = None
                    self.builders.pop(name, None)
                name = field(node, 'name')
                if name:
                    self.bindings[text(name)] = None
                    self.constants[text(name)] = None
                    self.builders.pop(text(name), None)
            if node.type == 'program':
                for child in children(node):
                    if child.type == 'import_statement':
                        self.import_names(child)
            for child in children(node):
                self.visit(child)
            self.bindings, self.constants, self.invalid, self.builders, self.builder_invalid = old
            return
        if node.type == 'import_statement':
            self.import_names(node)
            return
        if node.type == 'variable_declarator':
            value = field(node, 'value')
            if value:
                if value.type in {'object', 'array'}:
                    self.invalidate_builders(value)
                self.visit(value)
            name = field(node, 'name')
            # Untracked bindings must not leave a parent trusting an escaped entry.
            state = self.builder(value)
            constant = node.parent.type == 'lexical_declaration' and any(c.type == 'const' for c in node.parent.children)
            if state and (not constant or name.type != 'identifier'):
                state.invalidate()
            if constant:
                api = self.resolve(value)
                if name.type == 'identifier':
                    state = self.builder(value)
                    self.bind(text(name), api, self.literal(value))
                    if state:
                        if text(name) in self.invalid | self.builder_invalid:
                            state.invalidate()
                        else:
                            self.builders[text(name)] = state
                elif name.type == 'object_pattern':
                    resolved = self.literal(value)
                    resolved = resolved if isinstance(resolved, dict) else {}
                    for pair in children(name):
                        if pair.type == 'shorthand_property_identifier_pattern':
                            self.bind(text(pair), api + '.' + text(pair) if api else None, resolved.get(text(pair)))
                        elif pair.type == 'pair_pattern' and field(pair, 'value').type == 'identifier':
                            key = text(field(pair, 'key'))
                            self.bind(text(field(pair, 'value')), api + '.' + key if api else None, resolved.get(key))
            return
        for child in children(node):
            self.visit(child)
        if node.type == 'await_expression':
            operand = children(node)[0]
            while operand.type in {'as_expression', 'satisfies_expression', 'non_null_expression', 'parenthesized_expression'}:
                operand = children(operand)[0]
            if operand.id in self.key_values:
                self.key_values[node.id] = self.key_values[operand.id]
            elif operand.type == 'call_expression' and self.resolve(field(operand, 'function')) == 'jose.generateKeyPair':
                self.key_values[node.id] = generated_pair([self.literal(arg) for arg in children(field(operand, 'arguments'))])
        if node.type == 'new_expression':
            api = self.resolve(field(node, 'constructor'))
            if api and api.startswith('jose.') and api[5:] in JOSE_BUILDERS:
                self.builder_values[node.id] = JoseBuilder(api[5:])
        if node.type == 'call_expression':
            self.call(node)


def analyze_javascript(source, extension='.js'):
    """Return observations or fail closed on syntax errors; never execute source."""
    grammar = (tree_sitter_typescript.language_tsx() if extension == '.tsx' else
               tree_sitter_typescript.language_typescript() if extension in {'.ts', '.mts', '.cts'} else
               tree_sitter_javascript.language())
    tree = Parser(Language(grammar)).parse(source.encode('utf-8'))
    if tree.root_node.has_error:
        raise ValueError('JavaScript/TypeScript syntax error or unsupported syntax')
    analyzer = Analyzer()
    analyzer.visit(tree.root_node)
    for node in walk(tree.root_node):
        if node.type == 'object':
            names = {string_value(field(pair, 'key')) or text(field(pair, 'key')) for pair in children(node) if pair.type == 'pair'}
            if 'kty' in names and names & {'d', 'k'}:
                analyzer.import_lines.update(range(node.start_point.row + 1, node.end_point.row + 2))
        value = string_value(node)
        if value:
            for match in PEM.finditer(value):
                analyzer.import_lines.update(range(node.start_point.row + 1, node.end_point.row + 2))
                try:
                    load_pem_private_key(match.group().encode(), password=None)
                except (ValueError, TypeError, UnsupportedAlgorithm):
                    continue
                analyzer.emit('PEM-RSA-KEY', node, 'embedded-private-key', hashlib.sha256(match.group().encode()).hexdigest())
    grouped = {}
    for observation in analyzer.observations:
        grouped.setdefault((observation.line, observation.rule_id), set()).add(observation.evidence)
    return [Observation(rule, line, repr(sorted(evidence)), line in analyzer.import_lines)
            for (line, rule), evidence in sorted(grouped.items())]
