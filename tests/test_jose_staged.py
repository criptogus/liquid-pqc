"""Staged JOSE state must reflect executed statements and disjoint headers."""
import pytest
from liquid_pqc.code_scan import scan_code


def scan(tmp_path, source, extension='ts'):
    (tmp_path / ('app.' + extension)).write_text(source)
    result = scan_code(str(tmp_path))
    assert result.status == 'complete', result.errors
    return result.findings


@pytest.mark.parametrize(('body', 'rules'), [
    ("const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); s.setIssuedAt(); s.sign(key)", ['RSA-SIGN']),
    ("const s=new j.SignJWT({}); const a=s; a.setProtectedHeader({alg:'ES256'}); s.sign(key)", ['ECDSA-SIGN']),
    ("const s=new j.SignJWT({}); const a=s.setProtectedHeader({alg:'PS256'}); a.sign(key)", ['RSA-SIGN']),
    ("const s=new j.FlattenedSign(data); s.setUnprotectedHeader({alg:'RS256'}); s.sign(key)", ['RSA-SIGN']),
    ("new j.FlattenedSign(data).setProtectedHeader({typ:'JWT'}).setUnprotectedHeader({alg:'ES256'}).sign(key)", ['ECDSA-SIGN']),
    ("const e=new j.FlattenedEncrypt(data); e.setProtectedHeader({enc:'A128GCM'}); e.setSharedUnprotectedHeader({kid:'example'}); e.setUnprotectedHeader({alg:'RSA-OAEP-256'}); e.encrypt(key)", ['AES-128','RSA-ENCRYPT']),
    ("new j.FlattenedEncrypt(data).setSharedUnprotectedHeader({enc:'A128GCM'}).setUnprotectedHeader({alg:'ECDH-ES'}).encrypt(key)", ['AES-128','ECDH']),
    ("const s=new j.SignJWT({}); {s.setProtectedHeader({alg:'RS256'});} s.sign(key)", ['RSA-SIGN']),
    ("function f(){const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); return s.sign(key)}", ['RSA-SIGN']),
    ("const s=new j.SignJWT({}); s.sign(key); s.setProtectedHeader({alg:'RS256'}); s.sign(key)", ['RSA-SIGN']),
])
def test_staged_builders(tmp_path, body, rules):
    assert sorted(f.rule_id for f in scan(tmp_path, "import * as j from 'jose';\n"+body)) == sorted(rules)


@pytest.mark.parametrize('body', [
    "const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'});",
    "const s=new j.SignJWT({}); s.sign(key); s.setProtectedHeader({alg:'RS256'});",
    "const s=new j.SignJWT({}); s.setUnprotectedHeader({alg:'RS256'}); s.sign(key)",
    "new j.CompactSign(data).setUnprotectedHeader({alg:'RS256'}).sign(key)",
    "new j.CompactEncrypt(data).setUnprotectedHeader({alg:'RSA-OAEP',enc:'A128GCM'}).encrypt(key)",
    "new j.FlattenedSign(data).setProtectedHeader({alg:'RS256'}).setUnprotectedHeader({alg:'RS256'}).sign(key)",
    "new j.FlattenedSign(data).setProtectedHeader({kid:'a',alg:'RS256'}).setUnprotectedHeader({kid:'b'}).sign(key)",
    "new j.FlattenedEncrypt(data).setProtectedHeader({enc:'A128GCM'}).setSharedUnprotectedHeader({enc:'A128GCM'}).setUnprotectedHeader({alg:'RSA-OAEP'}).encrypt(key)",
    "const s=new j.FlattenedSign(data); s.setUnprotectedHeader({alg:'RS256'}); s.setUnprotectedHeader({alg:'ES256'}); s.sign(key)",
    "const s=new j.FlattenedSign(data); s.setUnprotectedHeader({...unknown,alg:'RS256'}); s.sign(key)",
    "const s=new j.FlattenedSign(data); s.setUnprotectedHeader({alg:'RS256'}); s.setProtectedHeader(unknown); s.sign(key)",
    "const s=new j.SignJWT({}); if(flag) s.setProtectedHeader({alg:'RS256'}); s.sign(key)",
    "const s=new j.SignJWT({}); if(flag){s.setProtectedHeader({alg:'RS256'});}else{s.setProtectedHeader({alg:'HS256'});} s.sign(key)",
    "const s=new j.SignJWT({}); flag && s.setProtectedHeader({alg:'RS256'}); s.sign(key)",
    "const s=new j.SignJWT({}); for(const x of xs){s.setProtectedHeader({alg:'RS256'});} s.sign(key)",
    "const s=new j.SignJWT({}); try{s.setProtectedHeader({alg:'RS256'});}catch(e){} s.sign(key)",
    "const s=new j.SignJWT({}); function configure(){s.setProtectedHeader({alg:'RS256'});} s.sign(key)",
    "const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); mutate(s); s.sign(key)",
    "const s=new j.SignJWT({}); const a=s; s.setProtectedHeader({alg:'RS256'}); mutate(a); s.sign(key)",
    "const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); s.unknown(); s.sign(key)",
    "const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); s.sign=fake; s.sign(key)",
    "const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); function f(s){s.sign(key)}",
    "const s=new j.SignJWT({}); {const s=fake;s.setProtectedHeader({alg:'RS256'});} s.sign(key)",
    "const s=new j.FlattenedEncrypt(data); s.setUnprotectedHeader({alg:'RSA-OAEP'}); s.encrypt(key)",
])
def test_ambiguous_or_invalid_state(tmp_path, body):
    assert scan(tmp_path, "import * as j from 'jose';\n"+body) == []


@pytest.mark.parametrize('body', [
    "const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); const box={s}; mutate(box); s.sign(key)",
    "const h={alg:'RS256'}; new j.SignJWT({}).setProtectedHeader(h).sign(mutate(h))",
    "const h={alg:'RS256'}; mutate(h); const s=new j.SignJWT({}); s.setProtectedHeader(h); s.sign(key)",
    "const h={alg:'RS256'}; const s=new j.SignJWT({}); s.setProtectedHeader(h); mutate(h); s.sign(key)",
    "const h={alg:'RS256'}; const a=h; const s=new j.SignJWT({}); s.setProtectedHeader(h); mutate(a); s.sign(key)",
    "const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); s['unknown'](); s.sign(key)",
    "const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); container.value=s; s.sign(key)",
    "const s=new j.SignJWT({}); s.setProtectedHeader({alg:'RS256'}); const a=s; a.setProtectedHeader({alg:'HS256'}); s.sign(key)",
    "const s=new j.SignJWT({}); const h={alg:'RS256'}; s.setProtectedHeader(h); h.alg='HS256'; s.sign(key)",
    "const s=new j.SignJWT({}); // s.setProtectedHeader({alg:'RS256'});\ns.sign(key)",
    "const s=new j.SignJWT({}); const example=\"s.setProtectedHeader({alg:'RS256'})\"; s.sign(key)",
])
def test_escaped_state_and_examples(tmp_path, body):
    assert scan(tmp_path, "import * as j from 'jose';\n" + body) == []


@pytest.mark.parametrize('extension', ['js','jsx','mjs','cjs','ts','tsx','mts','cts'])
def test_language_variants(tmp_path, extension):
    findings = scan(tmp_path, "import {FlattenedSign as Sign} from 'jose/jws/flattened/sign'; const s=new Sign(data); s.setUnprotectedHeader({alg:'RS256'}); s.sign(key)", extension)
    assert [f.rule_id for f in findings] == ['RSA-SIGN']


def test_objects_remain_independent(tmp_path):
    findings = scan(tmp_path, "import {SignJWT} from 'jose';\nconst a=new SignJWT({}); const b=new SignJWT({});\na.setProtectedHeader({alg:'RS256'}); b.setProtectedHeader({alg:'HS256'});\na.sign(key);\nb.sign(key)")
    assert [f.line for f in findings] == [4]


def test_header_bucket_and_resolved_algorithm_fingerprint(tmp_path):
    source = "import {FlattenedSign} from 'jose';\nconst alg='RS256'; const s=new FlattenedSign(data);\ns.setUnprotectedHeader({alg});\ns.sign(key)"
    first = scan(tmp_path, source)[0]
    moved = scan(tmp_path, '\n' + source.replace('s.sign(key)', 's.sign(/* comment */ key)'))[0]
    changed = scan(tmp_path, source.replace("'RS256'", "'PS256'"))[0]
    assert first.fingerprint == moved.fingerprint
    assert first.fingerprint != changed.fingerprint
    protected = scan(tmp_path, source.replace('setUnprotectedHeader', 'setProtectedHeader'))[0]
    assert first.fingerprint != protected.fingerprint
    assert first.line == 4


def test_baseline_sarif_and_failed_exports(tmp_path):
    import json
    from pathlib import Path
    from jsonschema import Draft7Validator
    from liquid_pqc.cli import main
    root=tmp_path/'src'; root.mkdir()
    source=root/'app.ts'
    source.write_text("import {FlattenedSign} from 'jose';\nconst s=new FlattenedSign(data);\ns.setUnprotectedHeader({alg:'RS256'});\ns.sign(key)")
    baseline, sarif=tmp_path/'baseline.json', tmp_path/'scan.sarif'
    assert main(['--path',str(root),'--write-baseline',str(baseline)]) == 0
    source.write_text(source.read_text()+"\nconst t=new FlattenedSign(data);\nt.setUnprotectedHeader({alg:'ES256'});\nt.sign(key)")
    args=['--path',str(root),'--baseline',str(baseline),'--fail-on-new','--sarif',str(sarif),'--sarif-root',str(tmp_path)]
    assert main(args) == 1
    report=json.loads(sarif.read_text())
    schema=json.loads((Path(__file__).parent/'schemas/sarif-2.1.0.json').read_text())
    assert not list(Draft7Validator(schema).iter_errors(report))
    results=report['runs'][0]['results']
    assert {r['baselineState'] for r in results} == {'new','unchanged'}
    assert [r['locations'][0]['physicalLocation']['region']['startLine'] for r in results] == [4,7]
    assert results[0]['locations'][0]['physicalLocation']['artifactLocation']['uri'] == 'src/app.ts'
    before=sarif.read_bytes()
    source.write_text('const = ;')
    assert main(args) == 2
    assert sarif.read_bytes() == before
