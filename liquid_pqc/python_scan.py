"""Import-aware Python AST analysis. Never execute or import the inspected source."""
from __future__ import annotations

import ast
from dataclasses import dataclass
import re

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_pem_private_key

PYTHON_ANALYSIS_VERSION = 'python-ast-v1'
ASYM = 'cryptography.hazmat.primitives.asymmetric.'
PRIMITIVES = 'cryptography.hazmat.primitives.'
UNKNOWN = object()

# Only calls resolved to these imported APIs count, not matching identifier text.
CALL_RULES = {
    ASYM + 'rsa.generate_private_key': 'RSA-KEYGEN',
    ASYM + 'padding.OAEP': 'RSA-ENCRYPT',
    ASYM + 'padding.PKCS1v15': 'RSA-SIGN',
    ASYM + 'ec.ECDH': 'ECDH',
    ASYM + 'ec.ECDSA': 'ECDSA-SIGN',
    ASYM + 'x25519.X25519PrivateKey.generate': 'ECDH',
    ASYM + 'x25519.X25519PrivateKey.from_private_bytes': 'ECDH',
    ASYM + 'x448.X448PrivateKey.generate': 'ECDH',
    ASYM + 'x448.X448PrivateKey.from_private_bytes': 'ECDH',
    ASYM + 'dh.generate_parameters': 'ECDH',
    PRIMITIVES + 'hashes.MD5': 'WEAK-HASH',
    PRIMITIVES + 'hashes.SHA1': 'WEAK-HASH',
    PRIMITIVES + 'ciphers.algorithms.AES128': 'AES-128',
    'hashlib.md5': 'WEAK-HASH',
    'hashlib.sha1': 'WEAK-HASH',
}
for package in ('Crypto', 'Cryptodome'):
    CALL_RULES.update({
        package + '.PublicKey.RSA.generate': 'RSA-KEYGEN',
        package + '.Cipher.PKCS1_OAEP.new': 'RSA-ENCRYPT',
        package + '.Cipher.PKCS1_v1_5.new': 'RSA-ENCRYPT',
        package + '.Signature.pkcs1_15.new': 'RSA-SIGN',
        package + '.Signature.pss.new': 'RSA-SIGN',
        package + '.Hash.MD5.new': 'WEAK-HASH',
        package + '.Hash.SHA1.new': 'WEAK-HASH',
    })
PEM = re.compile(r'-----BEGIN (RSA|EC) PRIVATE KEY-----[\s\S]+?-----END \1 PRIVATE KEY-----')
JWT_APIS = {'jwt.encode', 'jwt.decode', 'jwt.decode_complete',
            'jose.jwt.encode', 'jose.jwt.decode'}


@dataclass(frozen=True)
class Observation:
    rule_id: str
    line: int
    evidence: str
    redacted: bool = False


class LocalNames(ast.NodeVisitor):
    """Python function locals shadow outer imports throughout the function body."""
    def __init__(self):
        self.names = set()
        self.outer = set()

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.names.add(node.id)

    def visit_Import(self, node):
        self.names.update(a.asname or a.name.split('.')[0] for a in node.names)

    def visit_ImportFrom(self, node):
        self.names.update(a.asname or a.name for a in node.names)

    def visit_FunctionDef(self, node):
        self.names.add(node.name)

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Lambda(self, node):
        pass

    def visit_Global(self, node):
        self.outer.update(node.names)

    visit_Nonlocal = visit_Global

    def visit_ExceptHandler(self, node):
        if node.name:
            self.names.add(node.name)
        self.generic_visit(node)

    def visit_ListComp(self, node):
        pass  # Comprehension targets have a separate scope.

    visit_SetComp = visit_ListComp
    visit_DictComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp


class PythonAnalyzer(ast.NodeVisitor):
    def __init__(self):
        self.bindings = {}
        self.constants = {}
        self.observations = []
        self.class_outer = None

    def resolve(self, node):
        if isinstance(node, ast.Name):
            return self.bindings.get(node.id)
        if isinstance(node, ast.Attribute):
            parent = self.resolve(node.value)
            return parent + '.' + node.attr if parent else None
        if isinstance(node, ast.Call) and self.resolve(node.func) in {'jwt.PyJWT', 'jwt.api_jwt.PyJWT'}:
            return 'jwt'
        return None

    def literal(self, node):
        if isinstance(node, ast.Name):
            return self.constants.get(node.id, UNKNOWN)
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [self.literal(item) for item in node.elts]
        if isinstance(node, ast.Dict):
            keys = [self.literal(key) for key in node.keys]
            if all(isinstance(key, str) for key in keys):
                return dict(zip(keys, (self.literal(value) for value in node.values)))
        return UNKNOWN

    def argument(self, node, keyword, position):
        for arg in node.keywords:
            if arg.arg == keyword:
                return self.literal(arg.value)
        return self.literal(node.args[position]) if len(node.args) > position else UNKNOWN

    def emit(self, rule, node, api='', detail=None):
        # Structural evidence ignores formatting/comments but retains complete call arguments.
        def stable(value):
            if value is UNKNOWN:
                return ('unknown',)
            if isinstance(value, list):
                return [stable(item) for item in value]
            if isinstance(value, dict):
                return {key: stable(item) for key, item in sorted(value.items())}
            return value
        evidence = repr((api, stable(detail), ast.dump(node, include_attributes=False)))
        self.observations.append(Observation(rule, node.lineno, evidence))

    def visit_Import(self, node):
        for alias in node.names:
            name = alias.asname or alias.name.split('.')[0]
            self.bindings[name] = alias.name if alias.asname else name
            self.constants.pop(name, None)

    def visit_ImportFrom(self, node):
        for alias in node.names:
            name = alias.asname or alias.name
            self.bindings[name] = (node.module + '.' + alias.name) if node.module and not node.level else None
            self.constants.pop(name, None)

    def bind(self, target, value=None):
        if isinstance(target, ast.Name):
            self.bindings[target.id] = self.resolve(value)
            self.constants[target.id] = self.literal(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item)
        elif isinstance(target, ast.Attribute):
            # Monkey-patching a module invalidates its imported identity.
            while isinstance(target, ast.Attribute):
                target = target.value
            if isinstance(target, ast.Name):
                self.bind(target)

    def visit_Assign(self, node):
        self.visit(node.value)
        for target in node.targets:
            self.bind(target, node.value)

    def visit_AnnAssign(self, node):
        if node.value:
            self.visit(node.value)
        self.bind(node.target, node.value)

    def visit_AugAssign(self, node):
        self.visit(node.value)
        self.bind(node.target)

    visit_NamedExpr = visit_AnnAssign

    def visit_Delete(self, node):
        for target in node.targets:
            self.bind(target)

    def visit_Call(self, node):
        api = self.resolve(node.func)
        if api in CALL_RULES:
            self.emit(CALL_RULES[api], node, api)
        if api == 'hashlib.new':
            algorithm = self.argument(node, 'name', 0)
            if isinstance(algorithm, str) and algorithm.lower().replace('-', '') in {'md5', 'sha1'}:
                self.emit('WEAK-HASH', node, api, algorithm)
        if api in JWT_APIS:
            encode = api.endswith('.encode')
            algorithms = self.argument(node, 'algorithm' if encode else 'algorithms', 2)
            if encode:
                headers = self.argument(node, 'headers', 3)
                if isinstance(headers, dict) and 'alg' in headers:
                    algorithms = headers['alg']
            values = algorithms if isinstance(algorithms, list) else [algorithms]
            for rule, names in [('RSA-SIGN', {'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'}),
                                ('ECDSA-SIGN', {'ES256', 'ES384', 'ES512', 'ES256K'})]:
                if any(isinstance(value, str) and value in names for value in values):
                    self.emit(rule, node, api, algorithms)
        self.generic_visit(node)

    def check_private_key(self, node):
        # Documentation is not executable use, but a real embedded private key is still a secret.
        value = node.value
        if isinstance(value, bytes):
            value = value.decode('ascii', errors='ignore')
        if not isinstance(value, str):
            return
        for match in PEM.finditer(value):
            try:
                load_pem_private_key(match.group().encode(), password=None)
            except (ValueError, TypeError, UnsupportedAlgorithm):
                continue
            self.emit('PEM-RSA-KEY', node)
            break

    def function(self, node):
        for value in list(node.args.defaults) + [v for v in node.args.kw_defaults if v is not None]:
            self.visit(value)
        for decorator in getattr(node, 'decorator_list', []):
            self.visit(decorator)
        if hasattr(node, 'name'):
            # Defaults/decorators see the previous binding; the body sees the new function.
            self.bindings[node.name] = None
            self.constants.pop(node.name, None)
        old_bindings, old_constants = self.bindings, self.constants
        parent = self.class_outer or (old_bindings, old_constants)
        self.bindings, self.constants = parent[0].copy(), parent[1].copy()
        old_class = self.class_outer
        self.class_outer = None
        locals_ = LocalNames()
        body = node.body if isinstance(node.body, list) else [node.body]
        for statement in body:
            locals_.visit(statement)
        args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        args += [arg for arg in (node.args.vararg, node.args.kwarg) if arg]
        for name in (locals_.names - locals_.outer) | {arg.arg for arg in args}:
            self.bindings[name] = None
            self.constants[name] = UNKNOWN
        for statement in body:
            self.visit(statement)
        self.bindings, self.constants = old_bindings, old_constants
        self.class_outer = old_class
        if hasattr(node, 'name'):
            self.bindings[node.name] = None
            self.constants.pop(node.name, None)

    visit_FunctionDef = function
    visit_AsyncFunctionDef = function
    visit_Lambda = function

    def visit_ClassDef(self, node):
        for expression in node.bases + node.decorator_list + [k.value for k in node.keywords]:
            self.visit(expression)
        old_bindings, old_constants, old_class = self.bindings, self.constants, self.class_outer
        self.class_outer = (old_bindings, old_constants)
        self.bindings, self.constants = old_bindings.copy(), old_constants.copy()
        for statement in node.body:
            self.visit(statement)
        self.bindings, self.constants, self.class_outer = old_bindings, old_constants, old_class
        self.bindings[node.name] = None
        self.constants.pop(node.name, None)

    def visit_If(self, node):
        self.visit(node.test)
        constant = self.literal(node.test)
        if isinstance(constant, (bool, int, str, bytes)) or constant is None:
            for statement in (node.body if constant else node.orelse):
                self.visit(statement)
            return
        original = self.bindings, self.constants
        branches = []
        for statements in (node.body, node.orelse):
            self.bindings, self.constants = original[0].copy(), original[1].copy()
            for statement in statements:
                self.visit(statement)
            branches.append((self.bindings, self.constants))
        # Do not treat a conditional rebinding as an unconditional imported API.
        self.bindings, self.constants = {}, {}
        for index, target in enumerate((self.bindings, self.constants)):
            left, right = branches[0][index], branches[1][index]
            for key in left.keys() | right.keys():
                a, b = left.get(key, UNKNOWN), right.get(key, UNKNOWN)
                target[key] = a if a == b else (None if index == 0 else UNKNOWN)

    def visit_For(self, node):
        self.visit(node.iter)
        self.bind(node.target)
        for statement in node.body + node.orelse:
            self.visit(statement)

    visit_AsyncFor = visit_For

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars:
                self.bind(item.optional_vars)
        for statement in node.body:
            self.visit(statement)

    visit_AsyncWith = visit_With

    def visit_ExceptHandler(self, node):
        if node.name:
            self.bindings[node.name] = None
            self.constants.pop(node.name, None)
        for statement in node.body:
            self.visit(statement)

    def comprehension(self, node):
        old_bindings, old_constants = self.bindings, self.constants
        self.bindings, self.constants = old_bindings.copy(), old_constants.copy()
        for generator in node.generators:
            self.visit(generator.iter)
            self.bind(generator.target)
            for condition in generator.ifs:
                self.visit(condition)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)
        self.bindings, self.constants = old_bindings, old_constants

    visit_ListComp = comprehension
    visit_SetComp = comprehension
    visit_DictComp = comprehension
    visit_GeneratorExp = comprehension


def analyze_python(source: str) -> list[Observation]:
    tree = ast.parse(source)
    analyzer = PythonAnalyzer()
    analyzer.visit(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            analyzer.check_private_key(node)
    # Match the public finding contract: at most one result per rule/source line.
    unique = {}
    for observation in analyzer.observations:
        key = (observation.rule_id, observation.line)
        if key in unique:
            previous = unique[key]
            observation = Observation(observation.rule_id, observation.line,
                                      previous.evidence + '\n' + observation.evidence)
        unique[key] = observation
    return sorted(unique.values(), key=lambda value: (value.line, value.rule_id))
