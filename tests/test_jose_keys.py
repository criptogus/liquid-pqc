"""Generated key provenance, epk validation, and precision regressions."""
import pytest
from liquid_pqc.code_scan import scan_code

PREFIX = "import * as j from 'jose';\n"
PAIR = "const pair = await j.generateKeyPair('ECDH-ES', {crv:'P-256'});\n"
TERMINAL = "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({epk}).encrypt(pair.publicKey);"


def scan(tmp_path, source):
    (tmp_path / 'app.ts').write_text(PREFIX + source)
    result = scan_code(str(tmp_path))
    assert result.status == 'complete', result.errors
    return [f for f in result.findings if f.line == (PREFIX + source).count('\n') + 1]


@pytest.mark.parametrize('binding', [
    'const epk = pair.privateKey;',
    'const {privateKey: epk} = pair;',
    'const {privateKey} = pair; const epk = privateKey;',
    'const box = {key:pair.privateKey}; const epk = box.key;',
    'const alias = pair; const epk = alias.privateKey;',
    'const epk = (pair.privateKey as CryptoKey);',
])
def test_key_propagation(tmp_path, binding):
    assert [f.rule_id for f in scan(tmp_path, PAIR + binding + '\n' + TERMINAL)] == ['ECDH']


@pytest.mark.parametrize('binding', [
    'const epk = pair.publicKey;',
    'const epk = {type:"private", algorithm:{name:"ECDH"}};',
    'const epk = unknown;',
    'const epk = {kty:"EC",crv:"P-256",d:"example"};',
    'const epk = pair.privateKey; mutate(epk);',
    'const box = {key:pair.privateKey}; mutate(box); const epk = box.key;',
    'const epk = pair.privateKey; epk.algorithm = replacement;',
    'const epk = pair.privateKey; const params = {epk}; mutate(params);',
    "const other = await j.generateKeyPair('ECDH-ES',{crv:'P-384'}); const epk=other.privateKey;",
    "const other = await j.generateKeyPair('ES256'); const epk=other.privateKey;",
    "const other = await j.generateKeyPair('RSA-OAEP'); const epk=other.privateKey;",
    "const other = j.generateKeyPair('ECDH-ES'); const epk=other.privateKey;",
])
def test_invalid_or_unresolved_epk(tmp_path, binding):
    assert scan(tmp_path, PAIR + binding + '\n' + TERMINAL) == []


@pytest.mark.parametrize('curve', ['P-256', 'P-384', 'P-521', 'X25519'])
def test_general_recipients(tmp_path, curve):
    body = f"const pair=await j.generateKeyPair('ECDH-ES',{{crv:'{curve}'}}); const epk=pair.privateKey;\n"
    body += "new j.GeneralEncrypt(data).setProtectedHeader({enc:'A256GCM'}).addRecipient(pair.publicKey).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).setKeyManagementParameters({epk}).addRecipient(pair.publicKey).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).setKeyManagementParameters({epk}).encrypt();"
    assert [f.rule_id for f in scan(tmp_path, body)] == ['ECDH']


@pytest.mark.parametrize(('algorithm','member','expected'), [('RS256','privateKey',['RSA-SIGN']), ('RS256','publicKey',[]), ('ES256','privateKey',[])])
def test_signing_key_compatibility(tmp_path, algorithm, member, expected):
    body = f"const pair=await j.generateKeyPair('{algorithm}');\nnew j.SignJWT({{}}).setProtectedHeader({{alg:'RS256'}}).sign(pair.{member});"
    assert [f.rule_id for f in scan(tmp_path, body)] == expected


def test_examples_and_shadowed_generation(tmp_path):
    assert scan(tmp_path, "const j = fake;\nconst pair=await j.generateKeyPair('ECDH-ES'); const epk=pair.privateKey;\n" + TERMINAL) == []
    assert scan(tmp_path, '// ' + TERMINAL) == []


def test_curve_changes_fingerprint(tmp_path):
    source = PAIR + 'const epk=pair.privateKey;\n' + TERMINAL
    first = scan(tmp_path, source)[0]
    second = scan(tmp_path, source.replace('P-256','P-384'))[0]
    assert first.fingerprint != second.fingerprint


@pytest.mark.parametrize('options', ["{crv:{}}", "{crv:'invalid'}", "{extractable:'yes'}", "dynamic", "{...dynamic}"])
def test_unresolved_generation_options(tmp_path, options):
    body = f"const pair=await j.generateKeyPair('ECDH-ES',{options}); const epk=pair.privateKey;\n"
    assert scan(tmp_path, body + TERMINAL) == []


def test_incompatible_recipient_invalidates_whole_operation(tmp_path):
    body = PAIR + "const epk=pair.privateKey;\n"
    body += "new j.GeneralEncrypt(data).setProtectedHeader({enc:'A128GCM'}).addRecipient(pair.publicKey).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).setKeyManagementParameters({epk}).addRecipient(pair.privateKey).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).encrypt();"
    assert scan(tmp_path, body) == []


def test_epk_header_collision(tmp_path):
    assert scan(tmp_path, PAIR + 'const epk=pair.privateKey;\n' + TERMINAL.replace("enc:'A256GCM'", "enc:'A256GCM',epk:{}")) == []


def test_staged_epk_escape(tmp_path):
    body = PAIR + "const epk=pair.privateKey; const params={epk}; const b=new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters(params); mutate(epk);\n b.encrypt(pair.publicKey);"
    assert scan(tmp_path, body) == []


def test_formatting_stable_fingerprint(tmp_path):
    source = PAIR + 'const epk=pair.privateKey;\n' + TERMINAL
    assert scan(tmp_path, source)[0].fingerprint == scan(tmp_path, source.replace('.encrypt(', '.encrypt( /* comment */ '))[0].fingerprint
