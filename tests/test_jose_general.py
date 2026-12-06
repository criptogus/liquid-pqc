"""General JOSE builders retain independent entries and validate aggregate state."""
import pytest
from liquid_pqc.code_scan import scan_code


def scan(tmp_path, body, extension='ts', prefix="import * as j from 'jose';\n"):
    (tmp_path / ('app.'+extension)).write_text(prefix+body)
    result=scan_code(str(tmp_path))
    assert result.status == 'complete', result.errors
    return result.findings


@pytest.mark.parametrize(('body','rules'), [
    ("new j.GeneralSign(data).addSignature(k1).setProtectedHeader({alg:'RS256'}).addSignature(k2).setUnprotectedHeader({alg:'ES256'}).sign()", ['RSA-SIGN','ECDSA-SIGN']),
    ("const g=new j.GeneralSign(data); const a=g.addSignature(k1); const b=g.addSignature(k2); a.setProtectedHeader({alg:'RS256'}); b.setProtectedHeader({alg:'PS256'}); g.sign()", ['RSA-SIGN']),
    ("const g=new j.GeneralSign(data); const a=g.addSignature(k); const alias=a; alias.setUnprotectedHeader({alg:'ES256'}); a.sign()", ['ECDSA-SIGN']),
    ("new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256'}).done().sign()", ['RSA-SIGN']),
    ("const g=new j.GeneralSign(data); g.addSignature(k1).setProtectedHeader({alg:'HS256'}); g.addSignature(k2).setProtectedHeader({alg:'RS256'}); g.sign()", ['RSA-SIGN']),
    ("new j.GeneralEncrypt(data).setProtectedHeader({enc:'A128GCM'}).addRecipient(k1).setUnprotectedHeader({alg:'RSA-OAEP-256'}).addRecipient(k2).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).encrypt()", ['RSA-ENCRYPT','ECDH','AES-128']),
    ("const g=new j.GeneralEncrypt(data); const a=g.addRecipient(k1); const b=g.addRecipient(k2); a.setUnprotectedHeader({alg:'RSA-OAEP'}); b.setUnprotectedHeader({alg:'A256KW'}); g.setSharedUnprotectedHeader({enc:'A128GCM'}); a.encrypt()", ['RSA-ENCRYPT','AES-128']),
    ("new j.GeneralEncrypt(data).addRecipient(k).setUnprotectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).done().encrypt()", ['ECDH']),
    ("new j.GeneralEncrypt(data).setProtectedHeader({alg:'RSA-OAEP',enc:'A256GCM'}).addRecipient(k1).addRecipient(k2).encrypt()", ['RSA-ENCRYPT']),
    ("new j.GeneralEncrypt(data).setProtectedHeader({enc:'A256GCM'}).setAdditionalAuthenticatedData(aad).addRecipient(k,{}).setUnprotectedHeader({alg:'RSA-OAEP'}).encrypt()", ['RSA-ENCRYPT']),
])
def test_general_operations(tmp_path, body, rules):
    assert sorted(f.rule_id for f in scan(tmp_path,body)) == sorted(rules)


@pytest.mark.parametrize('body', [
    "const g=new j.GeneralSign(data); let s=g.addSignature(k).setProtectedHeader({alg:'RS256'}); s.unknown(); g.sign()",
    "const g=new j.GeneralSign(data); var s=g.addSignature(k).setProtectedHeader({alg:'RS256'}); g.sign()",
    "const g=new j.GeneralSign(data); const {sign}=g.addSignature(k).setProtectedHeader({alg:'RS256'}); g.sign()",
    "new j.GeneralSign(data).sign()",
    "new j.GeneralEncrypt(data).setProtectedHeader({alg:'RSA-OAEP',enc:'A128GCM'}).encrypt()",
    "new j.GeneralSign(data).setProtectedHeader({alg:'RS256'}).addSignature(k).sign()",
    "new j.GeneralEncrypt(data).setUnprotectedHeader({alg:'RSA-OAEP',enc:'A128GCM'}).addRecipient(k).encrypt()",
    "new j.GeneralEncrypt(data).addRecipient(k).setProtectedHeader({alg:'RSA-OAEP',enc:'A128GCM'}).encrypt()",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256'})",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256'}).addSignature(k2).sign()",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256'}).addSignature(k2).setProtectedHeader(unknown).sign()",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256'}).setUnprotectedHeader({alg:'RS256'}).sign()",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256'}).setProtectedHeader({alg:'PS256'}).sign()",
    "new j.GeneralEncrypt(data).setProtectedHeader({enc:'A128GCM'}).addRecipient(k).setUnprotectedHeader({alg:'RSA-OAEP',enc:'A128GCM'}).encrypt()",
    "new j.GeneralEncrypt(data).addRecipient(k1).setUnprotectedHeader({alg:'RSA-OAEP',enc:'A128GCM'}).addRecipient(k2).setUnprotectedHeader({alg:'RSA-OAEP',enc:'A256GCM'}).encrypt()",
    "new j.GeneralEncrypt(data).setProtectedHeader({enc:'A128GCM'}).addRecipient(k1).setUnprotectedHeader({alg:'dir'}).addRecipient(k2).setUnprotectedHeader({alg:'RSA-OAEP'}).encrypt()",
    "new j.GeneralEncrypt(data).setProtectedHeader({enc:'A128GCM'}).addRecipient(k1).setUnprotectedHeader({alg:'ECDH-ES'}).addRecipient(k2).setUnprotectedHeader({alg:'RSA-OAEP'}).encrypt()",
    "const g=new j.GeneralSign(data); g.addSignature(k1).setProtectedHeader({alg:'RS256'}); if(flag) g.addSignature(k2).setProtectedHeader({alg:'ES256'}); g.sign()",
    "const g=new j.GeneralSign(data); const a=g.addSignature(k); a.setProtectedHeader({alg:'RS256'}); mutate(a); g.sign()",
    "const g=new j.GeneralSign(data); const a=g.addSignature(k); a.setProtectedHeader({alg:'RS256'}); mutate(g); a.sign()",
    "const g=new j.GeneralSign(data); const a=g.addSignature(k).setProtectedHeader({alg:'RS256'}); a.sign=fake; g.sign()",
    "const g=new j.GeneralSign(data); const a=g.addSignature(k).setProtectedHeader({alg:'RS256'}); a.unknown(); g.sign()",
    "const g=new j.GeneralSign(data); const a=g.addSignature(k); for(const x of xs) a.setProtectedHeader({alg:'RS256'}); g.sign()",
    "new j.GeneralSign(data).addSignature().setProtectedHeader({alg:'RS256'}).sign()",
    "new j.GeneralSign(data).addSignature(...keys).setProtectedHeader({alg:'RS256'}).sign()",
    "new j.GeneralSign(data).addSignature(k, options).setProtectedHeader({alg:'RS256'}).sign()",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({...header,alg:'RS256'}).sign()",
])
def test_invalid_or_ambiguous_operations(tmp_path, body):
    assert scan(tmp_path,body) == []


@pytest.mark.parametrize('body', [
    "const g=new j.GeneralSign(data); const a=g.addSignature(k1); const b=g.addSignature(k2); a.setProtectedHeader({alg:'RS256',kid:'one'}); b.setProtectedHeader({alg:'ES256',kid:'two'}); b.sign()",
    "new j.GeneralSign(data).addSignature(k1).setProtectedHeader({alg:'RS256',b64:false,crit:['b64']}).addSignature(k2).setProtectedHeader({alg:'ES256',b64:false,crit:['b64']}).sign()",
    "const g=new j.GeneralSign(data); const a=g.addSignature(k1); const parent=a.done(); parent.addSignature(k2).setProtectedHeader({alg:'ES256'}); a.setProtectedHeader({alg:'RS256'}); parent.sign()",
])
def test_independent_signature_headers(tmp_path, body):
    assert {f.rule_id for f in scan(tmp_path,body)} == {'RSA-SIGN','ECDSA-SIGN'}


@pytest.mark.parametrize('body', [
    "new j.GeneralSign(data).addSignature(k1).setProtectedHeader({alg:'RS256',b64:false,crit:['b64']}).addSignature(k2).setProtectedHeader({alg:'ES256'}).sign()",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256',b64:false}).sign()",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256',b64:dynamic}).sign()",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256',crit:['b64']}).sign()",
    "new j.GeneralSign(data).addSignature(k).setUnprotectedHeader({alg:'RS256',crit:['custom']}).sign()",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256',kid:'a'}).setUnprotectedHeader({kid:'a'}).sign()",
    "new j.GeneralSign(data).addSignature(k1).setProtectedHeader({alg:'RS256'}).addSignature(k2).setProtectedHeader({alg:'unknown'}).sign()",
    "new j.GeneralEncrypt(data).setProtectedHeader({enc:'A128GCM',kid:'a'}).addRecipient(k).setUnprotectedHeader({alg:'RSA-OAEP',kid:'a'}).encrypt()",
    "const g=new j.GeneralEncrypt(data); const r=g.addRecipient(k); r.setUnprotectedHeader({alg:'RSA-OAEP',enc:'A128GCM'}); g.setProtectedHeader(header); g.encrypt()",
    "const g=new j.GeneralSign(data); const h={alg:'RS256'}; g.addSignature(k).setProtectedHeader(h); mutate(h); g.sign()",
    "const g=new j.GeneralEncrypt(data); const h={enc:'A128GCM'}; g.setProtectedHeader(h).addRecipient(k).setUnprotectedHeader({alg:'RSA-OAEP'}); mutate(h); g.encrypt()",
    "const g=new j.GeneralSign(data); const a=g.addSignature(k).setProtectedHeader({alg:'RS256'}); const box={a}; mutate(box); g.sign()",
    "function f(GeneralSign){new GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256'}).sign()}",
    "const example=\"new GeneralSign(data).addSignature(key).setProtectedHeader({alg:'RS256'}).sign()\"; // GeneralEncrypt RSA-OAEP",
    "const g=new j.GeneralSign(data); g.sign(); g.addSignature(k).setProtectedHeader({alg:'RS256'});",
    "new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256'}).done().done().sign()",
])
def test_additional_precision_controls(tmp_path,body):
    assert scan(tmp_path,body) == []


@pytest.mark.parametrize('extension',['js','jsx','mjs','cjs','ts','tsx','mts','cts'])
def test_import_alias_and_language_variants(tmp_path, extension):
    prefix="import {GeneralSign as Sign} from 'jose/jws/general/sign';\n"
    assert [f.rule_id for f in scan(tmp_path,"new Sign(data).addSignature(k).setUnprotectedHeader({alg:'RS256'}).sign()",extension,prefix)] == ['RSA-SIGN']


def test_recipient_subpath_import(tmp_path):
    prefix="import {GeneralEncrypt as Encrypt} from 'jose/jwe/general/encrypt';\n"
    assert [f.rule_id for f in scan(tmp_path,"new Encrypt(data).setProtectedHeader({enc:'A256GCM'}).addRecipient(k).setUnprotectedHeader({alg:'RSA-OAEP'}).encrypt()",prefix=prefix)] == ['RSA-ENCRYPT']


def test_unrelated_import_is_not_jose(tmp_path):
    assert scan(tmp_path,"new j.GeneralSign(data).addSignature(k).setProtectedHeader({alg:'RS256'}).sign()",prefix="import * as j from 'other';\n") == []


def test_separate_parents_do_not_share_entries(tmp_path):
    body="const a=new j.GeneralSign(data); const b=new j.GeneralSign(data);\na.addSignature(k).setProtectedHeader({alg:'RS256'});\nb.addSignature(k).setProtectedHeader({alg:'HS256'});\na.sign();\nb.sign();"
    assert [f.line for f in scan(tmp_path,body)] == [5]


def test_duplicate_entry_changes_fingerprint(tmp_path):
    body="const g=new j.GeneralSign(data);\ng.addSignature(k).setProtectedHeader({alg:'RS256'});\ng.sign()"
    first=scan(tmp_path,body)[0]
    moved=scan(tmp_path,'\n'+body.replace('g.sign()', 'g.sign(/* comment */)'))[0]
    doubled=scan(tmp_path,body.replace('g.sign()', "g.addSignature(k).setProtectedHeader({alg:'RS256'});\ng.sign()"))[0]
    assert first.fingerprint == moved.fingerprint
    assert first.fingerprint != doubled.fingerprint


def test_terminal_snapshots_do_not_include_future_entries(tmp_path):
    findings=scan(tmp_path,"const g=new j.GeneralSign(data);\ng.addSignature(k1).setProtectedHeader({alg:'RS256'});\ng.sign();\ng.addSignature(k2).setProtectedHeader({alg:'ES256'});\ng.sign()")
    assert [(f.line,f.rule_id) for f in findings] == [(4,'RSA-SIGN'),(6,'ECDSA-SIGN'),(6,'RSA-SIGN')]


def test_baseline_sarif_and_failure_preserves_export(tmp_path):
    import json
    from pathlib import Path
    from jsonschema import Draft7Validator
    from liquid_pqc.cli import main
    root=tmp_path/'src';root.mkdir()
    source=root/'app.ts'
    setup="import {GeneralSign} from 'jose';\nconst g=new GeneralSign(data);\ng.addSignature(k1).setProtectedHeader({alg:'RS256'});\n"
    source.write_text(setup+'g.sign();')
    baseline,sarif=tmp_path/'baseline.json',tmp_path/'scan.sarif'
    assert main(['--path',str(root),'--write-baseline',str(baseline)]) == 0
    source.write_text(setup+"g.addSignature(k2).setUnprotectedHeader({alg:'ES256'});\ng.sign();")
    args=['--path',str(root),'--baseline',str(baseline),'--fail-on-new','--sarif',str(sarif),'--sarif-root',str(tmp_path)]
    assert main(args) == 1
    report=json.loads(sarif.read_text())
    schema=json.loads((Path(__file__).parent/'schemas/sarif-2.1.0.json').read_text())
    assert not list(Draft7Validator(schema).iter_errors(report))
    results=report['runs'][0]['results']
    assert {r['baselineState'] for r in results} == {'new','unchanged'}
    assert {r['locations'][0]['physicalLocation']['region']['startLine'] for r in results} == {5}
    assert results[0]['locations'][0]['physicalLocation']['artifactLocation']['uri'] == 'src/app.ts'
    before=sarif.read_bytes()
    source.write_text('const = ;')
    assert main(args) == 2
    assert sarif.read_bytes() == before
