"""WebCrypto and jose detection must be tied to resolved operations."""
import pytest
from liquid_pqc.code_scan import scan_code


def scan(tmp_path, source, extension='ts'):
    path = tmp_path / ('app.' + extension)
    path.write_text(source)
    result = scan_code(str(tmp_path))
    assert result.status == 'complete', result.errors
    return result.findings


@pytest.mark.parametrize(('source', 'rules'), [
    ("crypto.subtle.digest('SHA-1', data)", ['WEAK-HASH']),
    ("window.crypto.subtle.digest({name:'SHA-1'}, data)", ['WEAK-HASH']),
    ("self.crypto.subtle.generateKey({name:'RSA-PSS', modulusLength:2048, hash:'SHA-256'}, true, ['sign'])", ['RSA-KEYGEN']),
    ("globalThis.crypto.subtle.encrypt({name:'RSA-OAEP'}, key, data)", ['RSA-ENCRYPT']),
    ("import {webcrypto as wc} from 'node:crypto'; wc.subtle.sign({name:'ECDSA',hash:'SHA-256'}, key, data)", ['ECDSA-SIGN']),
    ("import {subtle as s} from 'crypto'; s.verify('RSA-PSS', key, signature, data)", ['RSA-SIGN']),
    ("const {webcrypto:w}=require('node:crypto'); const {subtle:s}=w; s.deriveBits({name:'ECDH',public:peer}, key, 256)", ['ECDH']),
    ("const {subtle}=crypto; subtle.generateKey({name:'AES-GCM',length:128}, true, ['encrypt'])", ['AES-128']),
    ("crypto.subtle.deriveKey({name:'X25519', public:peer}, key, {name:'AES-GCM',length:128}, true, ['encrypt'])", ['ECDH','AES-128']),
    ("crypto.subtle.importKey('spki', bytes, {name:'RSA-OAEP',hash:'SHA-1'}, true, ['encrypt'])", ['RSA-ENCRYPT','WEAK-HASH']),
    ("crypto.subtle.wrapKey('raw', key, wrappingKey, {name:'RSA-OAEP'})", ['RSA-ENCRYPT']),
    ("crypto.subtle.unwrapKey('raw', bytes, key, {name:'RSA-OAEP'}, {name:'AES-GCM'}, true, ['encrypt'])", ['RSA-ENCRYPT']),
    ("const name='SHA-1'; crypto.subtle.digest({name}, data)", ['WEAK-HASH']),
    ("crypto.subtle.deriveBits({name:'PBKDF2',hash:{name:'SHA-1'},salt,iterations:1000}, key, 256)", ['WEAK-HASH']),
    ("import * as jose from 'jose'; jose.generateKeyPair('RS256')", ['RSA-KEYGEN']),
    ("import {generateKeyPair as gen} from 'jose/key/generate/keypair'; gen('ECDH-ES')", ['ECDH']),
    ("import {generateSecret} from 'jose'; generateSecret('A128GCM')", ['AES-128']),
    ("import {importSPKI} from 'jose'; importSPKI(pem, 'RS256')", ['RSA-SIGN']),
    ("import {importJWK} from 'jose'; importJWK({kty:'EC',alg:'ES256',x,y})", ['ECDSA-SIGN']),
    ("import {jwtVerify as verify} from 'jose'; verify(token,key,{algorithms:['RS256','ES256']})", ['RSA-SIGN','ECDSA-SIGN']),
    ("import {jwtDecrypt} from 'jose'; jwtDecrypt(token,key,{keyManagementAlgorithms:['RSA-OAEP-256'],contentEncryptionAlgorithms:['A128GCM']})", ['RSA-ENCRYPT','AES-128']),
    ("import {SignJWT} from 'jose'; new SignJWT({}).setProtectedHeader({alg:'PS256'}).setIssuedAt().setExpirationTime('2h').sign(key)", ['RSA-SIGN']),
    ("import {CompactSign as Sign} from 'jose/jws/compact/sign'; new Sign(data).setProtectedHeader({alg:'ES256'}).sign(key)", ['ECDSA-SIGN']),
    ("import * as j from 'jose'; new j.EncryptJWT({}).setProtectedHeader({alg:'RSA-OAEP-256',enc:'A128GCM'}).encrypt(key)", ['RSA-ENCRYPT','AES-128']),
    ("import {CompactEncrypt} from 'jose'; new CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).encrypt(key)", ['ECDH']),
    ("import {SignJWT} from 'jose'; const alg='RS256'; const signer=new SignJWT({}).setProtectedHeader({alg}); signer.sign(key)", ['RSA-SIGN']),
])
def test_supported_operations(tmp_path, source, rules):
    assert sorted(f.rule_id for f in scan(tmp_path, source)) == sorted(rules)


@pytest.mark.parametrize('source', [
    "crypto.subtle=fake; globalThis.crypto.subtle.digest('SHA-1',data)",
    "const a={name:'SHA-1'}; const b=a; b.name='SHA-256'; crypto.subtle.digest(a,data)",
    "crypto.subtle.digest({name:'SHA-1', [property]:'SHA-256'}, data)",
    "import {SignJWT} from 'jose'; const s=new SignJWT({}).setProtectedHeader({alg:'RS256'}); (function s(){s.sign(key)})()",
    "import {SignJWT} from 'jose'; const s=new SignJWT({}).setProtectedHeader({alg:'RS256'}); const alias=s; alias.setProtectedHeader(header); s.sign(key)",
    "import * as j from 'jose'; j.importSPKI(pem,'A128GCM')",
    "import * as j from 'jose'; j.importJWK({kty:'oct',alg:'RS256',k:'secret'})",
    "import {generateKeyPair} from 'jose/key/generate_key_pair'; generateKeyPair('RS256')",
    "for (const crypto of list) crypto.subtle.digest('SHA-1',data)",
    "for (let {crypto} of list) crypto.subtle.digest('SHA-1',data)",
    "for (crypto of list) {} crypto.subtle.digest('SHA-1',data)",
    "function f() {crypto.subtle.digest('SHA-1',data); for (var crypto of list) {}}",
    "import {SignJWT} from 'jose'; for (const SignJWT of classes) new SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key)",
    "const C=class crypto {method(){crypto.subtle.digest('SHA-1',data)}}",
    "namespace crypto {export const subtle=fake;} crypto.subtle.digest('SHA-1',data)",
    "enum crypto {subtle} crypto.subtle.digest('SHA-1',data)",
    "// crypto.subtle.digest('SHA-1',data)\nconst example = `new SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key)`;",
    "const crypto={subtle:fake}; crypto.subtle.digest('SHA-1',data)",
    "function f(crypto) {crypto.subtle.digest('SHA-1',data)}",
    "function f(window) {window.crypto.subtle.digest('SHA-1',data)}",
    "function f(globalThis) {globalThis.crypto.subtle.digest('SHA-1',data)}",
    "{crypto.subtle.digest('SHA-1',data); const crypto=fake;}",
    "crypto.subtle.digest('SHA-256',data)",
    "crypto.subtle.digest('MD5',data)",
    "crypto.subtle.encrypt({name:'AES-CTR',length:128,counter},key,data)",
    "crypto.subtle.importKey('raw',bytes,{name:'AES-GCM',length:128},true,['encrypt'])",
    "crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt'])",
    "crypto.subtle.digest({name:'SHA-256',hash:'SHA-1'},data)",
    "crypto.subtle.digest({name:'SHA-1', ...unknown},data)",
    "const options={name:'SHA-1'}; options.name='SHA-256'; crypto.subtle.digest(options,data)",
    "import {SignJWT} from 'not-jose'; new SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key)",
    "import type {SignJWT} from 'jose'; new SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key)",
    "import {SignJWT} from 'jose'; function f(SignJWT) {new SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key)}",
    "import {SignJWT} from 'jose'; new SignJWT({}).setProtectedHeader({alg:'RS256'})",
    "import {SignJWT} from 'jose'; new SignJWT({}).setProtectedHeader({alg:'HS256'}).sign(key)",
    "import {SignJWT} from 'jose'; new SignJWT({}).setProtectedHeader({...header,alg:'RS256'}).sign(key)",
    "import {SignJWT} from 'jose'; new SignJWT({}).setProtectedHeader({alg:'RS256'}).unknown().sign(key)",
    "import {SignJWT} from 'jose'; new SignJWT({}).setProtectedHeader({alg:'RS256'}).setProtectedHeader({alg:'HS256'}).sign(key)",
    "import {SignJWT} from 'jose'; const s=new SignJWT({}).setProtectedHeader({alg:'RS256'}); s.setProtectedHeader(header); s.sign(key)",
    "import {SignJWT} from 'jose'; const s=new SignJWT({}).setProtectedHeader({alg:'RS256'}); s.sign=fake; s.sign(key)",
    "import * as j from 'jose'; j.decodeJwt(token, {alg:'RS256'})",
    "import * as j from 'jose'; j.jwtVerify(token,key,{algorithms:['HS256']})",
    "import * as j from 'jose'; j.jwtVerify(token,key,{algorithms:[{},['RS256']]})",
    "import jose from 'jose'; new jose.SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key)",
    "import * as j from 'jose'; j.generateSecret('RS256')",
    "import * as j from 'jose'; j.generateKeyPair('A128GCM')",
    "import * as j from 'jose'; j.jwtDecrypt(token,key,{keyManagementAlgorithms:['RS256'],contentEncryptionAlgorithms:['RSA-OAEP']})",
])
def test_false_positive_controls(tmp_path, source):
    assert scan(tmp_path, source) == []


@pytest.mark.parametrize('extension', ['js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'mts', 'cts'])
def test_all_language_variants(tmp_path, extension):
    source = "import {SignJWT as Sign} from 'jose'; const alg='RS256'; new Sign({}).setProtectedHeader({alg}).sign(key); crypto.subtle.digest('SHA-1',data)"
    assert {f.rule_id for f in scan(tmp_path, source, extension)} == {'RSA-SIGN', 'WEAK-HASH'}


@pytest.mark.parametrize('builder,terminal,header,rule', [
    ('FlattenedSign', 'sign', "{alg:'ES256'}", 'ECDSA-SIGN'),
    ('FlattenedEncrypt', 'encrypt', "{alg:'ECDH-ES',enc:'A256GCM'}", 'ECDH'),
    ('CompactEncrypt', 'encrypt', "{alg:'dir',enc:'A128CBC-HS256'}", 'AES-128'),
])
def test_additional_builders(tmp_path, builder, terminal, header, rule):
    source = f"import {{{builder}}} from 'jose'; new {builder}(data).setProtectedHeader({header}).{terminal}(key)"
    assert [f.rule_id for f in scan(tmp_path, source)] == [rule]


@pytest.mark.parametrize('method', ['compactVerify', 'flattenedVerify', 'generalVerify'])
def test_signature_allowlists(tmp_path, method):
    source = f"import {{{method}}} from 'jose'; {method}(data,key,{{algorithms:['PS256']}})"
    assert [f.rule_id for f in scan(tmp_path, source)] == ['RSA-SIGN']


@pytest.mark.parametrize('method', ['compactDecrypt', 'flattenedDecrypt', 'generalDecrypt'])
def test_encryption_allowlists(tmp_path, method):
    source = f"import {{{method}}} from 'jose'; {method}(data,key,{{keyManagementAlgorithms:['ECDH-ES'],contentEncryptionAlgorithms:['A128GCM']}})"
    assert {f.rule_id for f in scan(tmp_path, source)} == {'ECDH', 'AES-128'}


def test_fingerprint_tracks_resolved_algorithms(tmp_path):
    source = "import {SignJWT} from 'jose'; const alg='RS256';\nnew SignJWT({}).setProtectedHeader({alg}).sign(key)"
    first = scan(tmp_path, source)[0]
    reformatted = scan(tmp_path, source.replace('\n', '\n\n').replace('.sign(key)', '.sign(/* comment */ key)'))[0]
    changed = scan(tmp_path, source.replace("'RS256'", "'RS512'"))[0]
    assert first.fingerprint == reformatted.fingerprint
    assert first.fingerprint != changed.fingerprint


def test_baseline_sarif_and_parser_failure(tmp_path, capsys):
    import json
    from pathlib import Path
    from jsonschema import Draft7Validator
    from liquid_pqc.cli import main
    root = tmp_path / 'source'; root.mkdir()
    path = root / 'app.ts'
    path.write_text("crypto.subtle.digest('SHA-1', data)")
    baseline, sarif = tmp_path / 'baseline.json', tmp_path / 'report.sarif'
    assert main(['--path', str(root), '--write-baseline', str(baseline)]) == 0
    path.write_text("crypto.subtle.digest('SHA-1', data)\nimport {SignJWT} from 'jose';\nnew SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key)")
    args = ['--path', str(root), '--baseline', str(baseline), '--fail-on-new', '--sarif', str(sarif), '--sarif-root', str(tmp_path)]
    assert main(args) == 1
    report = json.loads(sarif.read_text())
    schema = json.loads((Path(__file__).parent / 'schemas/sarif-2.1.0.json').read_text())
    assert not list(Draft7Validator(schema).iter_errors(report))
    results = report['runs'][0]['results']
    assert {r['baselineState'] for r in results} == {'new', 'unchanged'}
    assert [r['locations'][0]['physicalLocation']['region']['startLine'] for r in results] == [1, 3]
    before = sarif.read_bytes()
    path.write_text('crypto.subtle.digest(')
    assert main(args) == 2
    assert sarif.read_bytes() == before


def test_multiline_terminal_location(tmp_path):
    findings = scan(tmp_path, "import {SignJWT} from 'jose';\nnew SignJWT({})\n .setProtectedHeader({alg:'RS256'})\n .setIssuedAt()\n .sign(key)")
    assert [f.line for f in findings] == [5]
    assert '.sign(key)' in findings[0].snippet


def test_lexical_shadow_does_not_leak_outside_loop(tmp_path):
    findings = scan(tmp_path, "for (const crypto of list) crypto.subtle.digest('SHA-1',data);\ncrypto.subtle.digest('SHA-1',data)")
    assert [f.line for f in findings] == [2]
