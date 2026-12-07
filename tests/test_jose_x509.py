"""X.509 imports extract subject public keys, not issuer keys or certificate trust."""
import json
from datetime import datetime, timedelta, timezone
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519, x25519
from cryptography.x509.oid import NameOID
from liquid_pqc.code_scan import scan_code
from liquid_pqc.jose_imports import imported_key, UNRESOLVED_KEY


@pytest.fixture(scope='module')
def certificates():
    issuer=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Scanner test certificate')])
    now=datetime.now(timezone.utc)
    result={}
    for family,key in [('RSA',issuer),('P-256',ec.generate_private_key(ec.SECP256R1())),
                       ('P-384',ec.generate_private_key(ec.SECP384R1())),('P-521',ec.generate_private_key(ec.SECP521R1())),
                       ('Ed25519',ed25519.Ed25519PrivateKey.generate()),('X25519',x25519.X25519PrivateKey.generate())]:
        # Intentionally expired and signed by an RSA issuer even for EC subjects.
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(1).not_valid_before(now-timedelta(days=3)).not_valid_after(now-timedelta(days=2))
              .sign(issuer,hashes.SHA256()))
        result[family]=cert.public_bytes(ser.Encoding.PEM).decode()
    return result


def scan(tmp_path,body):
    (tmp_path/'app.ts').write_text("import * as j from 'jose';\n"+body)
    result=scan_code(str(tmp_path))
    assert result.status=='complete',result.errors
    return result.findings


@pytest.mark.parametrize('curve',['P-256','P-384','P-521','X25519'])
def test_certificate_recipient_with_generated_epk(tmp_path,certificates,curve):
    body=f"const certificate={json.dumps(certificates[curve])}; const key=await j.importX509(certificate,'ECDH-ES'); const box={{key}}; const {{key:recipient}}=box;\n"
    body+=f"const pair=await j.generateKeyPair('ECDH-ES',{{crv:'{curve}'}});\n"
    body+="new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({epk:pair.privateKey}).encrypt(recipient);"
    assert [f.rule_id for f in scan(tmp_path,body) if f.line==4]==['ECDH']


@pytest.mark.parametrize('algorithm',['RSA-OAEP','RSA-OAEP-256','RSA-OAEP-384','RSA-OAEP-512'])
def test_certificate_rsa_recipient(tmp_path,certificates,algorithm):
    body=f"const key=await j.importX509({json.dumps(certificates['RSA'])},'{algorithm}');\nnew j.GeneralEncrypt(data).setProtectedHeader({{enc:'A128GCM'}}).addRecipient(key).setUnprotectedHeader({{alg:'{algorithm}'}}).encrypt();"
    assert {f.rule_id for f in scan(tmp_path,body) if f.line==3}=={'RSA-ENCRYPT','AES-128'}


@pytest.mark.parametrize('family,algorithm,curve',[('RSA','RS256',''),('P-256','ES256','P-256'),('Ed25519','EdDSA','Ed25519')])
def test_subject_key_metadata_ignores_issuer_and_expiry(certificates,family,algorithm,curve):
    key=imported_key('importX509',[certificates[family],algorithm])
    assert key.kind=='public' and key.algorithm==algorithm and key.curve==curve
    assert key.usages==('verify',)


@pytest.mark.parametrize('value',['example','-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----',None,{},'-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----'])
def test_invalid_certificate_unresolved(value):
    assert imported_key('importX509',[value,'RS256'])==UNRESOLVED_KEY


@pytest.mark.parametrize('family,algorithm',[('RSA','ES256'),('P-256','RS256'),('P-384','ES256'),('Ed25519','ECDH-ES'),('X25519','EdDSA')])
def test_incompatible_algorithm(certificates,family,algorithm):
    assert imported_key('importX509',[certificates[family],algorithm])==UNRESOLVED_KEY


def test_certificate_public_key_cannot_sign_or_supply_epk(tmp_path,certificates):
    source=f"const key=await j.importX509({json.dumps(certificates['P-256'])},'ES256');\nnew j.SignJWT({{}}).setProtectedHeader({{alg:'ES256'}}).sign(key);"
    assert not [f for f in scan(tmp_path,source) if f.line==3]
    source=f"const key=await j.importX509({json.dumps(certificates['P-256'])},'ECDH-ES');\nnew j.CompactEncrypt(data).setProtectedHeader({{alg:'ECDH-ES',enc:'A256GCM'}}).setKeyManagementParameters({{epk:key}}).encrypt(key);"
    assert not [f for f in scan(tmp_path,source) if f.line==3]


@pytest.mark.parametrize('transform', [lambda s:s+s,lambda s:'prefix'+s,lambda s:s+'trailing',lambda s:s.replace('CERTIFICATE','PUBLIC KEY'),lambda s:s[:100],lambda s:s+' '*16384])
def test_unsupported_certificate_encodings(certificates,transform):
    assert imported_key('importX509',[transform(certificates['RSA']),'RS256'])==UNRESOLVED_KEY


@pytest.mark.parametrize('options',[None,{'extractable':'yes'},{'extra':True}])
def test_invalid_import_options(certificates,options):
    assert imported_key('importX509',[certificates['RSA'],'RS256',options])==UNRESOLVED_KEY


@pytest.mark.parametrize('options',[{}, {'extractable':True}, {'extractable':False}])
def test_supported_import_options(certificates,options):
    assert imported_key('importX509',[certificates['RSA'],'RS256',options]).kind=='public'


@pytest.mark.parametrize('binding', [
    'const key=j.importX509(certificate,"RSA-OAEP");',
    'const key=await j.importX509(unknown,"RSA-OAEP");',
    'let certificateCopy=certificate; certificateCopy=unknown; const key=await j.importX509(certificateCopy,"RSA-OAEP");',
])
def test_unresolved_recipient_not_external_fallback(tmp_path,certificates,binding):
    body=f"const certificate={json.dumps(certificates['RSA'])}; {binding}\nnew j.CompactEncrypt(data).setProtectedHeader({{alg:'RSA-OAEP',enc:'A128GCM'}}).encrypt(key);"
    assert not [f for f in scan(tmp_path,body) if f.line==3]


def test_mismatched_general_recipient_suppresses_operation(tmp_path,certificates):
    body=f"const key=await j.importX509({json.dumps(certificates['RSA'])},'RSA-OAEP');\nnew j.GeneralEncrypt(data).setProtectedHeader({{enc:'A128GCM'}}).addRecipient(key).setUnprotectedHeader({{alg:'RSA-OAEP'}}).addRecipient(key).setUnprotectedHeader({{alg:'ECDH-ES+A256KW'}}).encrypt();"
    assert not [f for f in scan(tmp_path,body) if f.line==3]


def test_wrong_ephemeral_curve(tmp_path,certificates):
    body=f"const key=await j.importX509({json.dumps(certificates['P-384'])},'ECDH-ES'); const pair=await j.generateKeyPair('ECDH-ES');\nnew j.CompactEncrypt(data).setProtectedHeader({{alg:'ECDH-ES',enc:'A256GCM'}}).setKeyManagementParameters({{epk:pair.privateKey}}).encrypt(key);"
    assert not [f for f in scan(tmp_path,body) if f.line==3]


def test_alias_subpath_and_typescript_wrapper(tmp_path,certificates):
    body=f"import {{importX509 as read}} from 'jose/key/import'; const readAlias=read; const key=(await (readAlias({json.dumps(certificates['RSA'])},'RSA-OAEP'))) as CryptoKey;\nnew j.CompactEncrypt(data).setProtectedHeader({{alg:'RSA-OAEP',enc:'A256GCM'}}).encrypt(key);"
    assert [f.rule_id for f in scan(tmp_path,body) if f.line==3]==['RSA-ENCRYPT']


def test_comments_examples_shadowing_and_malformed_literals(tmp_path):
    for source in ["// j.importX509(certificate,'RS256')", "const example=`j.importX509(certificate,'RS256')`;", "function f(j){j.importX509(certificate,'RS256')}", "await j.importX509('example','RS256')"]:
        assert scan(tmp_path,source)==[]


def test_dynamic_import_retains_only_explicit_hint(tmp_path):
    findings=scan(tmp_path,"const key=await j.importX509(certificate,'RS256');\nnew j.SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key);")
    assert [(f.rule_id,f.line) for f in findings]==[('RSA-SIGN',2)]


def test_source_mutation_and_builder_escape(tmp_path,certificates):
    body=f"const key=await j.importX509({json.dumps(certificates['RSA'])},'RSA-OAEP'); const b=new j.GeneralEncrypt(data).setProtectedHeader({{enc:'A128GCM'}}); b.addRecipient(key).setUnprotectedHeader({{alg:'RSA-OAEP'}}); mutate(key);\nb.encrypt();"
    assert not [f for f in scan(tmp_path,body) if f.line==3]


def test_baseline_fingerprint_and_sarif(tmp_path,certificates):
    from liquid_pqc.cli import main
    root=tmp_path/'src'; root.mkdir()
    body=f"const key=await j.importX509({json.dumps(certificates['RSA'])},'RSA-OAEP');\nnew j.CompactEncrypt(data).setProtectedHeader({{alg:'RSA-OAEP',enc:'A256GCM'}}).encrypt(key);"
    first=scan(root,body)
    moved=scan(root,body.replace('.encrypt(key)', '.encrypt( /* comment */ key)'))
    assert [f.fingerprint for f in first]==[f.fingerprint for f in moved]
    assert first[0].snippet=='[private key redacted]'
    baseline=tmp_path/'baseline.json'; sarif=tmp_path/'scan.sarif'
    assert main(['--path',str(root),'--write-baseline',str(baseline)])==0
    assert main(['--path',str(root),'--baseline',str(baseline),'--fail-on-new','--sarif',str(sarif),'--sarif-root',str(tmp_path)])==0
    results=json.loads(sarif.read_text())['runs'][0]['results']
    assert all(f['baselineState']=='unchanged' for f in results)
    assert any(f['locations'][0]['physicalLocation']['region']['startLine']==3 for f in results)


def pem_from_der(der):
    import base64
    return '-----BEGIN CERTIFICATE-----\n'+base64.b64encode(der).decode()+'\n-----END CERTIFICATE-----\n'


def test_restricted_rsa_subject_oid_is_not_normalized_away(certificates):
    cert=x509.load_pem_x509_certificate(certificates['RSA'].encode())
    der=cert.public_bytes(ser.Encoding.DER)
    der=der.replace(bytes.fromhex('06092a864886f70d010101'),bytes.fromhex('06092a864886f70d01010a'))
    assert imported_key('importX509',[pem_from_der(der),'PS256'])==UNRESOLVED_KEY


def test_version_one_certificate(certificates):
    cert=x509.load_pem_x509_certificate(certificates['RSA'].encode())
    def sequence(content):
        size=len(content); raw=size.to_bytes((size.bit_length()+7)//8,'big')
        return b'\x30'+(bytes([size]) if size<128 else bytes([0x80|len(raw)])+raw)+content
    tbs=cert.tbs_certificate_bytes
    length_bytes=(tbs[1]&0x7f) if tbs[1]&0x80 else 0
    content=tbs[2+length_bytes:]
    assert content.startswith(bytes.fromhex('a003020102'))
    tbs=sequence(content[5:])
    # Keep the original issuer signature bytes; importX509 does not verify them.
    signature=b'\x00'+cert.signature
    signature=b'\x03\x82'+len(signature).to_bytes(2,'big')+signature
    der=sequence(tbs+bytes.fromhex('300d06092a864886f70d01010b0500')+signature)
    assert x509.load_der_x509_certificate(der).version==x509.Version.v1
    assert imported_key('importX509',[pem_from_der(der),'RS256']).kind=='public'


@pytest.mark.parametrize('suffix',[b'\x00',b'garbage'])
def test_trailing_der_rejected(certificates,suffix):
    cert=x509.load_pem_x509_certificate(certificates['RSA'].encode())
    assert imported_key('importX509',[pem_from_der(cert.public_bytes(ser.Encoding.DER)+suffix),'RS256'])==UNRESOLVED_KEY
