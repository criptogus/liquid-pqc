"""Bounded, import-aware JS/TS syntax analysis without executing inspected code.

Tree-sitter supplies syntax trees; only resolved calls and literal private keys
produce observations. Dynamic bindings deliberately remain unresolved.
"""
from __future__ import annotations

import re
from tree_sitter import Language, Parser
import tree_sitter_javascript
import tree_sitter_typescript
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from .python_scan import Observation, PEM

JAVASCRIPT_ANALYSIS_VERSION = 'javascript-typescript-ast-v1'
JAVASCRIPT_EXTENSIONS = {'.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts'}
PARSER_PROFILE = {'tree-sitter': '0.23.2', 'javascript': '0.23.1', 'typescript': '0.23.2'}
MODULES = {'crypto': 'crypto', 'node:crypto': 'crypto', 'jsonwebtoken': 'jsonwebtoken'}
FUNCTIONS = {'function_declaration', 'function_expression', 'generator_function',
             'generator_function_declaration', 'arrow_function', 'method_definition'}
SCOPES = FUNCTIONS | {'statement_block', 'catch_clause', 'for_statement', 'for_in_statement', 'class_body'}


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
        self.bindings = {'require': 'require'}
        self.constants = {}
        self.observations = []
        self.invalid = set()

    def resolve(self, node):
        if not node:
            return None
        if node.type == 'identifier':
            return self.bindings.get(text(node))
        if node.type in {'as_expression', 'satisfies_expression', 'non_null_expression', 'parenthesized_expression'}:
            return self.resolve(children(node)[0])
        if node.type == 'member_expression':
            parent = self.resolve(field(node, 'object'))
            return parent + '.' + text(field(node, 'property')) if parent else None
        if node.type == 'call_expression' and self.resolve(field(node, 'function')) == 'require':
            args = children(field(node, 'arguments'))
            return MODULES.get(string_value(args[0])) if len(args) == 1 else None
        return None

    def literal(self, node):
        if not node:
            return None
        if node.type == 'identifier':
            return self.constants.get(text(node))
        if node.type in {'as_expression', 'satisfies_expression', 'non_null_expression', 'parenthesized_expression'}:
            return self.literal(children(node)[0])
        if node.type == 'array':
            return [self.literal(c) for c in children(node)]
        if node.type == 'object':
            result = {}
            for pair in children(node):
                if pair.type != 'pair':
                    return None  # Spread or shorthand properties are not resolved.
                key = field(pair, 'key')
                result[string_value(key) or text(key)] = self.literal(field(pair, 'value'))
            return result
        return string_value(node)

    def bind(self, name, api=None, value=None):
        if name not in self.invalid:
            self.bindings[name] = api
            self.constants[name] = value

    def prepare(self, node, function_scope=False):
        """Predeclare lexical names and invalidate writes conservatively.

        A write anywhere in this scope prevents inference for that binding, even
        before the write. This avoids treating conditional mutations as constants.
        """
        pending = list(children(node))
        while pending:
            child = pending.pop()
            if child.type in {'function_declaration', 'generator_function_declaration', 'class_declaration'}:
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
        for child in walk(node):
            if child.type in {'assignment_expression', 'augmented_assignment_expression', 'update_expression'}:
                target = field(child, 'left') or field(child, 'argument')
                while target and target.type in {'member_expression', 'subscript_expression'}:
                    target = field(target, 'object')
                for name in pattern_names(target):
                    self.invalid.add(name)
                    self.bindings[name] = None
                    self.constants[name] = None

    def import_names(self, node):
        source = MODULES.get(string_value(field(node, 'source')))
        if any(c.type == 'type' for c in node.children):
            return
        clause = next((c for c in children(node) if c.type == 'import_clause'), None)
        for child in children(clause):
            if child.type == 'identifier':
                self.bind(text(child), source)
            elif child.type == 'namespace_import':
                self.bind(text(children(child)[-1]), source)
            elif child.type == 'named_imports':
                for spec in children(child):
                    if any(c.type == 'type' for c in spec.children):
                        continue
                    name = text(field(spec, 'name'))
                    self.bind(text(field(spec, 'alias')) or name, (source if name == 'default' else source + '.' + name) if source else None)

    def emit(self, rule, node, api, detail=None):
        self.observations.append(Observation(rule, node.start_point.row + 1,
                                             repr((api, detail, canonical(node)))))

    def call(self, node):
        api = self.resolve(field(node, 'function'))
        args = children(field(node, 'arguments'))
        first = self.literal(args[0]) if args else None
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
        if node.type in SCOPES or node.type == 'program':
            old = self.bindings, self.constants, self.invalid
            self.bindings, self.constants, self.invalid = self.bindings.copy(), self.constants.copy(), self.invalid.copy()
            self.prepare(node, node.type in FUNCTIONS or node.type == 'program')
            if node.type in FUNCTIONS or node.type == 'catch_clause':
                parameters = field(node, 'parameters') or field(node, 'parameter')
                for name in pattern_names(parameters):
                    self.bindings[name] = None
                    self.constants[name] = None
                name = field(node, 'name')
                if name:
                    self.bindings[text(name)] = None
            if node.type == 'program':
                for child in children(node):
                    if child.type == 'import_statement':
                        self.import_names(child)
            for child in children(node):
                self.visit(child)
            self.bindings, self.constants, self.invalid = old
            return
        if node.type == 'import_statement':
            self.import_names(node)
            return
        if node.type == 'variable_declarator':
            value = field(node, 'value')
            if value:
                self.visit(value)
            name = field(node, 'name')
            # Mutable declarations are deliberately unresolved.
            if node.parent.type == 'lexical_declaration' and any(c.type == 'const' for c in node.parent.children):
                api = self.resolve(value)
                if name.type == 'identifier':
                    self.bind(text(name), api, self.literal(value))
                elif name.type == 'object_pattern':
                    for pair in children(name):
                        if pair.type == 'shorthand_property_identifier_pattern':
                            self.bind(text(pair), api + '.' + text(pair) if api else None)
                        elif pair.type == 'pair_pattern' and field(pair, 'value').type == 'identifier':
                            key = text(field(pair, 'key'))
                            self.bind(text(field(pair, 'value')), api + '.' + key if api else None)
            return
        if node.type == 'call_expression':
            self.call(node)
        for child in children(node):
            self.visit(child)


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
        value = string_value(node)
        if value:
            for match in PEM.finditer(value):
                try:
                    load_pem_private_key(match.group().encode(), password=None)
                except (ValueError, TypeError, UnsupportedAlgorithm):
                    continue
                analyzer.emit('PEM-RSA-KEY', node, 'embedded-private-key', match.group())
    grouped = {}
    for observation in analyzer.observations:
        grouped.setdefault((observation.line, observation.rule_id), set()).add(observation.evidence)
    return [Observation(rule, line, repr(sorted(evidence)))
            for (line, rule), evidence in sorted(grouped.items())]
