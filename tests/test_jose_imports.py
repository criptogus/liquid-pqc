"""Literal key imports propagate only validated, bounded public metadata."""
import base64
import json
import pytest
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa, x25519, ed25519
from liquid_pqc.code_scan import scan_code
from liquid_pqc.jose_imports import imported_key, UNRESOLVED_KEY


def b64(value):
    if isinstance(value, int):
        value = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode()


@pytest.fixture(scope='module')
def material():
    result = {}
    for name, key in [('P-256', ec.generate_private_key(ec.SECP256R1())), ('P-384', ec.generate_private_key(ec.SECP384R1())),
                      ('P-521', ec.generate_private_key(ec.SECP521R1())), ('RSA', rsa.generate_private_key(public_exponent=65537, key_size=2048)),
                      ('X25519', x25519.X25519PrivateKey.generate()), ('Ed25519', ed25519.Ed25519PrivateKey.generate())]:
        public = key.public_key()
        if isinstance(key, ec.EllipticCurvePrivateKey):
            n = public.public_numbers(); size = (key.key_size + 7) // 8
            jwk = dict(kty='EC', crv=name, x=b64(n.x.to_bytes(size, 'big')), y=b64(n.y.to_bytes(size, 'big')))
            private = dict(jwk, d=b64(key.private_numbers().private_value.to_bytes(size, 'big')))
        elif isinstance(key, rsa.RSAPrivateKey):
            n = key.private_numbers(); jwk = dict(kty='RSA', n=b64(n.public_numbers.n), e=b64(n.public_numbers.e))
            private = dict(jwk, **{field:b64(getattr(n, attr)) for field, attr in [('d','d'),('p','p'),('q','q'),('dp','dmp1'),('dq','dmq1'),('qi','iqmp')]})
        else:
            jwk = dict(kty='OKP', crv=name, x=b64(public.public_bytes(ser.Encoding.Raw,ser.PublicFormat.Raw)))
            private = dict(jwk, d=b64(key.private_bytes(ser.Encoding.Raw,ser.PrivateFormat.Raw,ser.NoEncryption())))
        result[name] = dict(public=jwk, private=private, pkcs8=key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()).decode(),
                            spki=public.public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo).decode())
    return result


def scan(tmp_path, body, extension='.ts'):
    path = tmp_path / ('app' + extension)
    path.write_text("import * as j from 'jose';\n" + body)
    result = scan_code(str(tmp_path))
    assert result.status == 'complete', result.errors
    return result


def terminal(tmp_path, body):
    return [f for f in scan(tmp_path, body).findings if f.line == body.count('\n') + 2]


@pytest.mark.parametrize('method,slot', [('importJWK','private'),('importPKCS8','pkcs8')])
@pytest.mark.parametrize('curve', ['P-256','P-384','P-521','X25519'])
def test_imported_epk_propagates(tmp_path, material, method, slot, curve):
    data = json.dumps(material[curve][slot])
    body = f"const key=await j.{method}({data},'ECDH-ES'); const box={{key}}; const {{key:epk}}=box;\n"
    body += f"const pair=await j.generateKeyPair('ECDH-ES',{{crv:'{curve}'}});\n"
    body += "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({epk}).encrypt(pair.publicKey);"
    assert [f.rule_id for f in terminal(tmp_path, body)] == ['ECDH']


@pytest.mark.parametrize('method,slot', [('importJWK','public'),('importSPKI','spki')])
@pytest.mark.parametrize('curve', ['P-256','P-384','P-521','X25519'])
def test_imported_recipient_with_generated_epk(tmp_path, material, method, slot, curve):
    body = f"const recipient=await j.{method}({json.dumps(material[curve][slot])},'ECDH-ES');\n"
    body += f"const pair=await j.generateKeyPair('ECDH-ES',{{crv:'{curve}'}});\n"
    body += "new j.GeneralEncrypt(data).setProtectedHeader({enc:'A256GCM'}).addRecipient(recipient).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).setKeyManagementParameters({epk:pair.privateKey}).addRecipient(recipient).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).encrypt();"
    assert [f.rule_id for f in terminal(tmp_path, body)] == ['ECDH']


@pytest.mark.parametrize('method,slot', [('importJWK','private'),('importPKCS8','pkcs8')])
@pytest.mark.parametrize('family,algorithm,rule', [('RSA','RS256','RSA-SIGN'),('RSA','PS256','RSA-SIGN'),('P-256','ES256','ECDSA-SIGN')])
def test_imported_signing_key(tmp_path, material, method, slot, family, algorithm, rule):
    body=f"const key=await j.{method}({json.dumps(material[family][slot])},'{algorithm}');\nnew j.SignJWT({{}}).setProtectedHeader({{alg:'{algorithm}'}}).sign(key);"
    assert [f.rule_id for f in terminal(tmp_path,body)] == [rule]


@pytest.mark.parametrize('method,slot', [('importJWK','public'),('importSPKI','spki')])
def test_imported_rsa_encryption(tmp_path,material,method,slot):
    body=f"const key=await j.{method}({json.dumps(material['RSA'][slot])},'RSA-OAEP-256');\nnew j.CompactEncrypt(data).setProtectedHeader({{alg:'RSA-OAEP-256',enc:'A128GCM'}}).encrypt(key);"
    assert {f.rule_id for f in terminal(tmp_path,body)} == {'RSA-ENCRYPT','AES-128'}


@pytest.mark.parametrize('change', ['bad_d','wrong_curve','public_epk','signing_key','usage','duplicate_ops','bad_ext','bad_options','unawaited','escaped','mutation'])
def test_invalid_epk_is_not_inferred(tmp_path,material,change):
    jwk=dict(material['P-256']['private']); alg='ECDH-ES'; options='{}'; await_='await '; suffix=''
    if change=='bad_d': jwk['d']='example'
    if change=='wrong_curve': jwk=dict(material['P-384']['private'])
    if change=='public_epk': del jwk['d']
    if change=='signing_key': alg='ES256'
    if change=='usage': jwk['key_ops']=['deriveKey']
    if change=='duplicate_ops': jwk['key_ops']=['deriveBits','deriveBits']
    if change=='bad_ext': jwk['ext']='true'
    if change=='bad_options': options='{extractable:"yes"}'
    if change=='unawaited': await_=''
    if change=='escaped': suffix='mutate(epk);'
    if change=='mutation': suffix='epk.algorithm=other;'
    body=f"const epk={await_}j.importJWK({json.dumps(jwk)},'{alg}',{options}); {suffix}\nconst pair=await j.generateKeyPair('ECDH-ES');\n"
    body+="new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({epk}).encrypt(pair.publicKey);"
    assert terminal(tmp_path,body)==[]


@pytest.mark.parametrize('value', ['"example"','unknown','{kty:"EC",crv:"P-256",d:"example",x:"x",y:"y"}'])
def test_unresolved_import_not_external_key_fallback(tmp_path,value):
    assert terminal(tmp_path,f"const key=await j.importJWK({value},'ES256');\nnew j.SignJWT({{}}).setProtectedHeader({{alg:'ES256'}}).sign(key);")==[]


def test_jwk_fallback_and_explicit_algorithm(tmp_path,material):
    jwk=dict(material['P-256']['private'],alg='ES256')
    body=f"const key=await j.importJWK({json.dumps(jwk)});\nnew j.SignJWT({{}}).setProtectedHeader({{alg:'ES256'}}).sign(key);"
    assert [f.rule_id for f in terminal(tmp_path,body)]==['ECDSA-SIGN']
    # importJWK's explicit argument selects the CryptoKey algorithm.
    assert imported_key('importJWK',[dict(jwk,alg='ECDH-ES'),'ES256']).algorithm=='ES256'


@pytest.mark.parametrize('size,expected', [(16,True),(32,False)])
def test_oct_returns_raw_symmetric_bytes(tmp_path,size,expected):
    jwk={'kty':'oct','k':b64(b'x'*size),'alg':'RS256'}
    body=f"const key=await j.importJWK({json.dumps(jwk)});\nnew j.CompactEncrypt(data).setProtectedHeader({{alg:'dir',enc:'A128GCM'}}).encrypt(key);"
    assert bool(terminal(tmp_path,body))==expected


def test_private_material_is_not_in_report_snippet(tmp_path,material):
    jwk=material['P-256']['private']
    result=scan(tmp_path,f"const key=await j.importJWK({json.dumps(jwk)},'ES256');")
    assert result.findings
    assert all(f.snippet=='[private key redacted]' for f in result.findings)
    assert jwk['d'] not in repr(result.findings)


def test_invalid_pem_and_wrong_api(material):
    for method,value in [('importPKCS8',material['P-256']['spki']),('importSPKI',material['P-256']['pkcs8']),('importPKCS8','-----BEGIN PRIVATE KEY-----\nexample\n-----END PRIVATE KEY-----')]:
        assert imported_key(method,[value,'ECDH-ES']) == UNRESOLVED_KEY


@pytest.mark.parametrize('field,value', [
    ('x','example'),('y','example'),('d',''),('crv','P-384'),('crv',{}),
    ('key_ops',[]),('key_ops',['verify']),('key_ops',['sign','sign']),('key_ops','sign'),
    ('key_ops',[None]),('ext',1),
])
def test_bad_jwk_material_and_metadata(material,field,value):
    jwk=dict(material['P-256']['private']); jwk[field]=value
    assert imported_key('importJWK',[jwk,'ES256'])==UNRESOLVED_KEY


@pytest.mark.parametrize('method,slot', [('importJWK','public'),('importSPKI','spki')])
def test_public_import_cannot_sign(tmp_path,material,method,slot):
    body=f"const key=await j.{method}({json.dumps(material['RSA'][slot])},'RS256');\nnew j.GeneralSign(data).addSignature(key).setProtectedHeader({{alg:'RS256'}}).sign();"
    assert terminal(tmp_path,body)==[]


def test_invalid_recipient_invalidates_siblings(tmp_path,material):
    body=f"const key=await j.importSPKI({json.dumps(material['RSA']['spki'])},'RSA-OAEP');\n"
    body+="new j.GeneralEncrypt(data).setProtectedHeader({enc:'A128GCM'}).addRecipient(key).setUnprotectedHeader({alg:'RSA-OAEP'}).addRecipient(key).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).encrypt();"
    assert terminal(tmp_path,body)==[]


@pytest.mark.parametrize('method,slot', [('importJWK','private'),('importPKCS8','pkcs8')])
def test_real_key_wrong_algorithm_unresolved(material,method,slot):
    assert imported_key(method,[material['P-256'][slot],'RS256'])==UNRESOLVED_KEY
    assert imported_key(method,[material['RSA'][slot],'ECDH-ES'])==UNRESOLVED_KEY


def test_rsa_crt_material_is_validated(material):
    jwk=dict(material['RSA']['private'],qi=b64(1))
    assert imported_key('importJWK',[jwk,'RS256'])==UNRESOLVED_KEY
    assert imported_key('importJWK',[dict(material['RSA']['private'],oth=[]),'RS256'])==UNRESOLVED_KEY


@pytest.mark.parametrize('curve,algorithm', [('Ed25519','EdDSA'),('Ed25519','Ed25519'),('X25519','ECDH-ES')])
def test_okp_private_public_consistency(material,curve,algorithm):
    jwk=material[curve]['private']
    assert imported_key('importJWK',[jwk,algorithm]).kind=='private'
    assert imported_key('importJWK',[dict(jwk,x=b64(bytes(32))),algorithm])==UNRESOLVED_KEY


def test_import_aliases_subpath_typescript_and_examples(tmp_path,material):
    pem=json.dumps(material['P-256']['pkcs8'])
    body=f"import {{importPKCS8 as read}} from 'jose/key/import'; const key=(await (read({pem},'ES256'))) as CryptoKey;\nnew j.SignJWT({{}}).setProtectedHeader({{alg:'ES256'}}).sign(key);"
    assert [f.rule_id for f in terminal(tmp_path,body)]==['ECDSA-SIGN']
    example="// j.importJWK({kty:'EC',alg:'ES256'})\nconst example=`await j.importPKCS8('example','ES256')`;"
    assert scan(tmp_path,example).findings==[]
    shadow="function f(j) { return j.importJWK({kty:'EC',alg:'ES256'}); }"
    assert scan(tmp_path,shadow).findings==[]


@pytest.mark.parametrize('prefix', ['mutate(jwk);', 'jwk.x=replacement;', 'const alias=jwk; alias.d=replacement;'])
def test_mutated_import_source_is_unresolved(tmp_path,material,prefix):
    body=f"const jwk={json.dumps(material['P-256']['private'])}; {prefix} const key=await j.importJWK(jwk,'ES256');\nnew j.SignJWT({{}}).setProtectedHeader({{alg:'ES256'}}).sign(key);"
    assert terminal(tmp_path,body)==[]


def test_literal_invalid_import_has_no_algorithm_finding(tmp_path):
    assert scan(tmp_path,"await j.importJWK({kty:'EC',crv:'P-256',x:'example',y:'example'},'ES256');").findings==[]
    assert scan(tmp_path,"await j.importPKCS8('example','RS256');").findings==[]


def test_fingerprints_and_evidence_do_not_expose_private_material(tmp_path,material):
    from liquid_pqc.javascript_scan import analyze_javascript
    jwk=material['P-256']['private']
    source=f"const key=await j.importJWK({json.dumps(jwk)},'ES256');\nnew j.SignJWT({{}}).setProtectedHeader({{alg:'ES256'}}).sign(key);"
    original=terminal(tmp_path,source)[0]
    assert terminal(tmp_path,source.replace('.sign(key)', '.sign( /* layout */ key)'))[0].fingerprint==original.fingerprint
    assert jwk['d'] not in repr(analyze_javascript("import * as j from 'jose';\n"+source))
    public_source=source.replace(json.dumps(jwk),json.dumps(material['P-256']['public']))
    assert terminal(tmp_path,public_source)==[]


def test_sarif_terminal_location_and_baseline(tmp_path,material,capsys):
    from liquid_pqc.cli import main
    source=tmp_path/'source'; source.mkdir()
    body=f"const key=await j.importPKCS8({json.dumps(material['P-256']['pkcs8'])},'ES256');\nnew j.SignJWT({{}}).setProtectedHeader({{alg:'ES256'}}).sign(key);"
    scan(source,body)
    baseline=tmp_path/'baseline.json'; sarif=tmp_path/'report.sarif'
    assert main(['--path',str(source),'--write-baseline',str(baseline)])==0
    assert main(['--path',str(source),'--baseline',str(baseline),'--fail-on-new','--sarif',str(sarif),'--sarif-root',str(tmp_path)])==0
    report=json.loads(sarif.read_text()); findings=report['runs'][0]['results']
    assert all(f['baselineState']=='unchanged' for f in findings)
    assert any(f['locations'][0]['physicalLocation']['region']['startLine']==3 and f['ruleId']=='ECDSA-SIGN' for f in findings)
    assert material['P-256']['private']['d'] not in sarif.read_text()


def test_shared_line_private_object_is_redacted(tmp_path,material):
    source=f"const jwk={json.dumps(material['P-256']['private'])}; crypto.subtle.digest('SHA-1',data);\nawait j.importJWK(jwk,'ES256');"
    result=scan(tmp_path,source)
    assert result.findings and all(f.snippet=='[private key redacted]' for f in result.findings)


def test_extractability_options_override_jwk_ext(material):
    jwk=dict(material['P-256']['private'],ext=False,key_ops=['sign'])
    assert imported_key('importJWK',[jwk,'ES256',{'extractable':True}]).kind=='private'
    assert imported_key('importJWK',[jwk,'ES256',None])==UNRESOLVED_KEY


@pytest.mark.parametrize('method,slot', [('importJWK','private'),('importPKCS8','pkcs8'),('importSPKI','spki')])
def test_unsupported_options_stay_unresolved(material,method,slot):
    assert imported_key(method,[material['P-256'][slot],'ES256',{'unknown':True}])==UNRESOLVED_KEY
