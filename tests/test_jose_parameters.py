"""Key-management inputs and critical extensions are context, not algorithms."""
import pytest
from liquid_pqc.code_scan import scan_code


def scan(tmp_path, body):
    (tmp_path/'app.ts').write_text("import * as j from 'jose';\n"+body)
    result=scan_code(str(tmp_path))
    assert result.status == 'complete',result.errors
    return result.findings


@pytest.mark.parametrize(('body','rules'), [
    ("new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({apu:new Uint8Array([1]),apv:new Uint8Array([2])}).encrypt(key)", ['ECDH']),
    ("new j.FlattenedEncrypt(data).setProtectedHeader({alg:'PBES2-HS256+A128KW',enc:'A256GCM'}).setKeyManagementParameters({p2c:4096,p2s:new Uint8Array(16)}).encrypt(key)", ['AES-128']),
    ("new j.EncryptJWT({}).setProtectedHeader({alg:'A128GCMKW',enc:'A256GCM'}).setKeyManagementParameters({iv:new Uint8Array(12)}).encrypt(key)", ['AES-128']),
    ("const g=new j.GeneralEncrypt(data).setProtectedHeader({enc:'A256GCM'}); const r=g.addRecipient(k1); r.setUnprotectedHeader({alg:'ECDH-ES+A256KW'}); r.setKeyManagementParameters({apu:new TextEncoder().encode('Alice')}); g.addRecipient(k2).setUnprotectedHeader({alg:'RSA-OAEP'}); g.encrypt()", ['ECDH','RSA-ENCRYPT']),
    ("new j.SignJWT({}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:'v1'}).sign(key,{crit:{custom:true}})", ['RSA-SIGN']),
    ("new j.FlattenedSign(data).setProtectedHeader({crit:['custom']}).setUnprotectedHeader({alg:'ES256',custom:42}).sign(key,{crit:{custom:false}})", ['ECDSA-SIGN']),
    ("new j.CompactEncrypt(data).setProtectedHeader({alg:'RSA-OAEP',enc:'A256GCM',crit:['custom'],custom:true}).encrypt(key,{crit:{custom:true}})", ['RSA-ENCRYPT']),
    ("new j.GeneralSign(data).addSignature(k1,{crit:{custom:true}}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:'v1'}).addSignature(k2).setProtectedHeader({alg:'ES256'}).sign()", ['RSA-SIGN','ECDSA-SIGN']),
    ("new j.GeneralEncrypt(data).setProtectedHeader({enc:'A256GCM',crit:['custom'],custom:1}).addRecipient(k1,{crit:{custom:true}}).setUnprotectedHeader({alg:'RSA-OAEP'}).addRecipient(k2,{crit:{custom:true}}).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).setKeyManagementParameters({apu:new Uint8Array([1])}).encrypt()", ['RSA-ENCRYPT','ECDH']),
])
def test_supported_options_and_parameters(tmp_path,body,rules):
    assert sorted(f.rule_id for f in scan(tmp_path,body)) == sorted(rules)


@pytest.mark.parametrize('body', [
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:'v1'}).sign(key)",
    "new j.FlattenedSign(data).setProtectedHeader({crit:['custom']}).setUnprotectedHeader({alg:'RS256',custom:1}).sign(key,{crit:{custom:true}})",
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256',crit:['custom']}).sign(key,{crit:{custom:false}})",
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256',crit:[]}).sign(key)",
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256',crit:['custom','custom'],custom:1}).sign(key,{crit:{custom:true}})",
    "new j.FlattenedSign(data).setUnprotectedHeader({alg:'RS256',crit:['custom'],custom:1}).sign(key,{crit:{custom:false}})",
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key,{crit:{custom:'yes'}})",
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key,options)",
    "new j.FlattenedSign(data).setProtectedHeader({crit:['b64']}).setUnprotectedHeader({alg:'RS256',b64:false}).sign(key,{crit:{b64:false}})",
    "new j.GeneralSign(data).addSignature(k1,{crit:{custom:true}}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:1}).addSignature(k2).setProtectedHeader({alg:'ES256',crit:['custom'],custom:1}).sign()",
    "new j.GeneralEncrypt(data).setProtectedHeader({alg:'RSA-OAEP',enc:'A256GCM'}).setKeyManagementParameters({}).addRecipient(key).encrypt()",
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256'}).setKeyManagementParameters({p2c:2048}).sign(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({apu:'Alice'}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({apu:new Uint8Array([1]),apv:new Uint8Array([1])}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'PBES2-HS256+A128KW',enc:'A256GCM'}).setKeyManagementParameters({p2c:0}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'PBES2-HS256+A128KW',enc:'A256GCM'}).setKeyManagementParameters({p2s:new Uint8Array(7)}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'A128GCMKW',enc:'A256GCM'}).setKeyManagementParameters({iv:new Uint8Array(16)}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({apu:new Uint8Array([1])}).setKeyManagementParameters({}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters(params).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({...params}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'RSA-OAEP',enc:'A256GCM'}).setKeyManagementParameters({alg:'ECDH-ES'}).encrypt(key)",
    "function f(Uint8Array){new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({apu:new Uint8Array([1])}).encrypt(key)}",
])
def test_invalid_or_unresolved_context(tmp_path,body):
    assert scan(tmp_path,body) == []


@pytest.mark.parametrize('body', [
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'PBES2-HS256+A128KW',enc:'A256GCM'}).setKeyManagementParameters({p2c:1.5}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'PBES2-HS256+A128KW',enc:'A256GCM'}).setKeyManagementParameters({p2c:true}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'PBES2-HS256+A128KW',enc:'A256GCM',p2c:2048}).setKeyManagementParameters({p2c:4096}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({epk:key}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({p2c:2048}).encrypt(key)",
    "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({apu:new Uint8Array([,1])}).encrypt(key)",
    "globalThis.Uint8Array=fake; new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({apu:new Uint8Array([1])}).encrypt(key)",
    "const p={apu:new Uint8Array([1])}; const e=new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}); e.setKeyManagementParameters(p); mutate(p.apu); e.encrypt(key)",
    "const o={crit:{custom:true}}; const g=new j.GeneralSign(data); g.addSignature(k,o).setProtectedHeader({alg:'RS256',crit:['custom'],custom:1}); mutate(o.crit); g.sign()",
    "const c={custom:true}; const o={crit:c}; mutate(c); new j.SignJWT({}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:1}).sign(key,o)",
    "const c={custom:true}; const o={algorithms:['RS256'],crit:c}; mutate(c); j.jwtVerify(token,key,o)",
    "const c={custom:true}; const g=new j.GeneralSign(data); g.addSignature(k,{crit:c}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:1}); mutate(c); g.sign()",
    "const p={p2c:4096}; const e=new j.CompactEncrypt(data).setProtectedHeader({alg:'PBES2-HS256+A128KW',enc:'A256GCM'}); if(flag)e.setKeyManagementParameters(p); e.encrypt(key)",
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:unknown}).sign(key,{crit:{custom:true}})",
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:1}).sign(key,{crit:{...recognition,custom:true}})",
    "new j.SignJWT({}).setProtectedHeader({alg:'RS256',crit:['__proto__'],__proto__:1}).sign(key,{crit:{__proto__:false}})",
    "new j.CompactSign(data).setProtectedHeader({alg:'RS256',b64:false,crit:['b64']}).sign(key)",
    "j.jwtVerify(token,key,{algorithms:['RS256'],crit:{custom:'yes'}})",
    "j.jwtDecrypt(token,key,{keyManagementAlgorithms:['RSA-OAEP'],crit:unknown})",
])
def test_mutations_and_unsupported_inputs(tmp_path,body):
    assert scan(tmp_path,body) == []


@pytest.mark.parametrize('body', [
    "const p={p2c:4096}; const e=new j.CompactEncrypt(data); const alias=e; e.setProtectedHeader({alg:'PBES2-HS256+A128KW',enc:'A256GCM'}); alias.setKeyManagementParameters(p); e.encrypt(key)",
    "new j.FlattenedEncrypt(data).setProtectedHeader({enc:'A256GCM',crit:['custom']}).setUnprotectedHeader({alg:'A128GCMKW',custom:false}).setKeyManagementParameters({iv:new Uint8Array(12)}).encrypt(key,{crit:{custom:false}})",
])
def test_staged_parameters_and_false_recognition_flag(tmp_path,body):
    assert [f.rule_id for f in scan(tmp_path,body)] == ['AES-128']


@pytest.mark.parametrize('extension',['js','jsx','mjs','cjs','ts','tsx','mts','cts'])
def test_language_variants(tmp_path,extension):
    path=tmp_path/('source.'+extension)
    path.write_text("import {GeneralSign} from 'jose'; const c={custom:true}; new GeneralSign(data).addSignature(key,{crit:c}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:1}).sign()")
    result=scan_code(str(tmp_path))
    assert result.status=='complete'
    assert [f.rule_id for f in result.findings]==['RSA-SIGN']


def test_parameter_and_option_evidence(tmp_path):
    source="const e=new j.CompactEncrypt(data); e.setProtectedHeader({alg:'PBES2-HS256+A128KW',enc:'A256GCM'}); e.setKeyManagementParameters({p2c:4096}); e.encrypt(key)"
    first=scan(tmp_path,source)[0]
    moved=scan(tmp_path,'\n'+source.replace('e.encrypt(key)', 'e.encrypt(/* comment */ key)'))[0]
    changed=scan(tmp_path,source.replace('4096','8192'))[0]
    assert first.fingerprint==moved.fingerprint
    assert first.fingerprint!=changed.fingerprint
    source="const c={custom:true}; const g=new j.GeneralSign(data); g.addSignature(key,{crit:c}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:1}); g.sign()"
    assert scan(tmp_path,source)[0].fingerprint != scan(tmp_path,source.replace('custom:true','custom:false'))[0].fingerprint


def test_direct_verification_options(tmp_path):
    assert [f.rule_id for f in scan(tmp_path,"j.jwtVerify(token,key,{algorithms:['RS256'],crit:{custom:true}})")] == ['RSA-SIGN']
    assert [f.rule_id for f in scan(tmp_path,"j.jwtDecrypt(token,key,{keyManagementAlgorithms:['RSA-OAEP'],crit:{custom:false}})")] == ['RSA-ENCRYPT']


def test_baseline_sarif_and_syntax_failure(tmp_path):
    import json
    from pathlib import Path
    from jsonschema import Draft7Validator
    from liquid_pqc.cli import main
    root=tmp_path/'src';root.mkdir()
    source=root/'app.ts'
    source.write_text("import {GeneralSign} from 'jose';\nconst g=new GeneralSign(data);\ng.addSignature(k,{crit:{custom:true}}).setProtectedHeader({alg:'RS256',crit:['custom'],custom:1});\ng.sign();")
    baseline,sarif=tmp_path/'baseline.json',tmp_path/'scan.sarif'
    assert main(['--path',str(root),'--write-baseline',str(baseline)])==0
    source.write_text(source.read_text().replace('g.sign();',"g.addSignature(k2).setProtectedHeader({alg:'ES256'});\ng.sign();"))
    args=['--path',str(root),'--baseline',str(baseline),'--fail-on-new','--sarif',str(sarif),'--sarif-root',str(tmp_path)]
    assert main(args)==1
    report=json.loads(sarif.read_text())
    schema=json.loads((Path(__file__).parent/'schemas/sarif-2.1.0.json').read_text())
    assert not list(Draft7Validator(schema).iter_errors(report))
    results=report['runs'][0]['results']
    assert {r['baselineState'] for r in results}=={'new','unchanged'}
    assert {r['locations'][0]['physicalLocation']['region']['startLine'] for r in results}=={5}
    before=sarif.read_bytes();source.write_text('const = ;')
    assert main(args)==2
    assert sarif.read_bytes()==before
