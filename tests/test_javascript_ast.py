"""Behavioral regressions for JavaScript and TypeScript syntax analysis."""
import pytest
from liquid_pqc.code_scan import scan_code


def scan(tmp_path, source, extension='js'):
    (tmp_path / ('source.' + extension)).write_text(source)
    return scan_code(str(tmp_path))


@pytest.mark.parametrize('extension', ['js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'mts', 'cts'])
def test_real_crypto_calls(tmp_path, extension):
    result = scan(tmp_path, "import {createHash as hash} from 'node:crypto'; hash('md5');", extension)
    assert result.status == 'complete'
    assert [f.rule_id for f in result.findings] == ['WEAK-HASH']
    assert result.text_files_scanned == 0


@pytest.mark.parametrize('source', [
    "// crypto.createHash('md5')\n/* generateKeyPairSync('rsa') */",
    '''const example = "crypto.createHash('md5')"; const template = `createECDH('x')`;''',
    "const regex = /createHash('md5')/;",
    "const createHash = x => x; createHash('md5');",
    "import {createHash} from 'unrelated'; createHash('md5');",
    "import {createHash} from 'crypto'; function f(createHash) {createHash('md5')}",
    "import {createHash} from 'crypto'; {createHash('md5'); let createHash;}",
    "import {createHash} from 'crypto'; function f() {createHash('md5'); var createHash;}",
    "import {createHash} from 'crypto'; createHash = fake; createHash('md5');",
    "import {createHash} from 'crypto'; if (flag) createHash = fake; createHash('md5');",
    "function f(require) {const crypto = require('crypto'); crypto.createHash('md5')}",
    "import crypto from 'crypto'; crypto.createHash('sha256'); crypto.createSign('SHA256');",
    "import c from 'crypto'; c.createSign('RSA-SHA256');",
    "import jwt from 'jsonwebtoken'; jwt.verify(data, key, {algorithms:[{}]});",
    "import {createHash as h} from 'crypto'; const c=h; function f(c) {c('md5')}",
    "import * as c from 'crypto'; c.createHash=fake; c.createHash('md5');",
    "import require from 'unrelated'; const c=require('crypto'); c.createHash('md5');",
    "const header = '-----BEGIN RSA PRIVATE KEY-----';",
])
def test_non_crypto_examples_and_shadows(tmp_path, source):
    result = scan(tmp_path, source)
    assert result.status == 'complete'
    assert not result.findings


@pytest.mark.parametrize(('source', 'rules'), [
    ("import {default as c} from 'crypto'; c.createHash('md5')", ['WEAK-HASH']),
    ("function f() {h('md5')} import {createHash as h} from 'crypto';", ['WEAK-HASH']),
    ("const c=require('node:crypto'); c.createHash('sha1')", ['WEAK-HASH']),
    ("const {createHash: h}=require('crypto'); h('md5')", ['WEAK-HASH']),
    ("import * as c from 'crypto'; const h=c.createHash; h(`md5`)", ['WEAK-HASH']),
    ("import c from 'crypto'; c.generateKeyPairSync('rsa', {}); c.publicEncrypt(key, data)", ['RSA-KEYGEN','RSA-ENCRYPT']),
    ("import c from 'crypto'; c.createECDH('prime256v1'); c.createDiffieHellman(2048)", ['ECDH']),
    ("import c from 'crypto'; c.createSign('RSA-SHA256'); c.createCipheriv('aes-128-gcm', key, iv)", ['AES-128']),
    ("import jwt from 'jsonwebtoken'; jwt.sign(data, key, {algorithm:'RS256'})", ['RSA-SIGN']),
    ("const jwt=require('jsonwebtoken'); jwt.verify(data, key, {algorithms:['ES256']})", ['ECDSA-SIGN']),
    ("import {createHash as h} from 'crypto'; const algorithm='md5'; h(algorithm)", ['WEAK-HASH']),
    ("import {createHash as h} from 'crypto'; const text=`result: ${h('md5')}`", ['WEAK-HASH']),
    ("import {createHash as h} from 'crypto'; h('m\\u00645')", ['WEAK-HASH']),
])
def test_supported_apis(tmp_path, source, rules):
    result = scan(tmp_path, source)
    assert result.status == 'complete'
    assert sorted(f.rule_id for f in result.findings) == sorted(rules)


def test_typescript_and_jsx(tmp_path):
    result = scan(tmp_path, '''import {createHash as h} from 'crypto';
const algorithm: string = 'md5';
const C = () => <div>createECDH('example'){h(algorithm as string)}</div>;
''', 'tsx')
    assert [f.rule_id for f in result.findings] == ['WEAK-HASH']
    assert result.findings[0].line == 3


def test_type_only_import(tmp_path):
    result = scan(tmp_path, "import type {createHash} from 'crypto'; createHash('md5')", 'ts')
    assert not result.findings


def test_syntax_error_has_no_regex_fallback(tmp_path):
    result = scan(tmp_path, "import {createHash} from 'crypto'; createHash('md5'); const = ;")
    assert result.status == 'inconclusive'
    assert result.files_scanned == 0
    assert not result.findings
    assert 'AST analysis failed' in result.errors[0]


def test_fingerprints_ignore_comments_and_layout(tmp_path):
    first = scan(tmp_path, "import {createHash as h} from 'crypto'; h('md5')").findings[0]
    second = scan(tmp_path, "import {createHash as h} from 'crypto';\n h( /* example */ 'md5' )").findings[0]
    assert first.fingerprint == second.fingerprint


def test_embedded_private_key_is_redacted(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()).decode()
    result = scan(tmp_path, 'const example = `' + pem + '`;')
    assert [f.rule_id for f in result.findings] == ['PEM-RSA-KEY']
    assert result.findings[0].snippet == '[private key redacted]'


def test_baseline_sarif_and_failed_exports(tmp_path, capsys):
    import json
    from liquid_pqc.cli import main
    from jsonschema import Draft7Validator
    from pathlib import Path
    root = tmp_path / 'src'; root.mkdir()
    source = root / 'app.ts'
    source.write_text("import {createHash as h} from 'crypto'; h('md5');")
    baseline = tmp_path / 'baseline.json'
    assert main(['--path', str(root), '--write-baseline', str(baseline)]) == 0
    sarif = tmp_path / 'scan.sarif'
    args = ['--path', str(root), '--baseline', str(baseline), '--fail-on-new', '--sarif', str(sarif), '--sarif-root', str(tmp_path)]
    source.write_text("import {createHash as h} from 'crypto';\nh(/* comment */ 'md5');\nh('sha1');")
    assert main(args) == 1
    report = json.loads(sarif.read_text())
    schema = json.loads((Path(__file__).parent / 'schemas/sarif-2.1.0.json').read_text())
    assert not list(Draft7Validator(schema).iter_errors(report))
    results = report['runs'][0]['results']
    assert {r['baselineState'] for r in results} == {'new', 'unchanged'}
    assert [r['locations'][0]['physicalLocation']['region']['startLine'] for r in results] == [2, 3]
    assert results[0]['locations'][0]['physicalLocation']['artifactLocation']['uri'] == 'src/app.ts'
    before = sarif.read_bytes()
    source.write_text('const = ;')
    assert main(args) == 2
    assert sarif.read_bytes() == before


def test_javascript_policy_invalidates_baseline(tmp_path, monkeypatch):
    from liquid_pqc import reporting
    first = reporting.scan_profile()
    monkeypatch.setattr(reporting, 'JAVASCRIPT_ANALYSIS_VERSION', 'different-policy')
    assert reporting.scan_profile() != first
