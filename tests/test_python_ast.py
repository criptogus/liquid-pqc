import json
import textwrap

import pytest

from liquid_pqc.code_scan import scan_code
from liquid_pqc.cli import main


def scan(tmp_path, source):
    (tmp_path / 'app.py').write_text(textwrap.dedent(source))
    return scan_code(str(tmp_path))


@pytest.mark.parametrize('source', [
    '# hashlib.md5(data) and RSA.generate(2048)\n',
    '\'\'\'Example: jwt.encode(payload, key, algorithm="RS256")\'\'\'\n',
    'example = \'rsa.generate_private_key(public_exponent=65537)\'\n',
    'algorithms = ["RS256", "ES256"]\n',
    'import hashlib\n',
    'def md5(value): return value\nmd5(data)\n',
    'import hashlib\ndef f(hashlib):\n    return hashlib.md5(data)\n',
    'import hashlib\nhashlib = custom\nhashlib.md5(data)\n',
])
def test_comments_examples_and_unrelated_names_are_not_crypto_use(tmp_path, source):
    result = scan(tmp_path, source)
    assert result.status == 'complete'
    assert result.findings == []


@pytest.mark.parametrize('source,rule', [
    ('import hashlib as h\nh.md5(data)', 'WEAK-HASH'),
    ('from hashlib import sha1 as digest\ndigest(data)', 'WEAK-HASH'),
    ('from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as generate\ngenerate(key_size=2048, public_exponent=65537)', 'RSA-KEYGEN'),
    ('from Crypto.PublicKey import RSA as keygen\nkeygen.generate(2048)', 'RSA-KEYGEN'),
    ('from cryptography.hazmat.primitives.asymmetric import ec as curves\ncurves.ECDH()', 'ECDH'),
    ('import jwt as tokens\nALGORITHM="RS256"\ntokens.encode(payload, key, algorithm=ALGORITHM)', 'RSA-SIGN'),
    ('from jwt import decode as verify\nverify(token, key, algorithms=["ES256"])', 'ECDSA-SIGN'),
])
def test_resolves_real_imports_and_aliases(tmp_path, source, rule):
    result = scan(tmp_path, source)
    assert result.status == 'complete'
    assert [f.rule_id for f in result.findings] == [rule]


def test_syntax_error_is_inconclusive_not_regex_fallback(tmp_path, capsys):
    (tmp_path / 'broken.py').write_text('import hashlib\nhashlib.md5(\n')
    output = tmp_path / 'out.sarif'
    assert main(['--path', str(tmp_path), '--sarif', str(output), '--sarif-root', str(tmp_path), '--json']) == 2
    result = json.loads(capsys.readouterr().out)
    assert result['score'] is None and result['coverage']['files_scanned'] == 0
    assert not output.exists()


@pytest.mark.parametrize('source,expected', [
    ('import hashlib\nf = hashlib.sha1\nf(data)', ['WEAK-HASH']),
    ('import hashlib\nhashlib.new("sha-1", data)', ['WEAK-HASH']),
    ('import hashlib\nhashlib.new("sha256", data)', []),
    ('from cryptography.hazmat.primitives.asymmetric import ec\nec.SECP256R1()', []),
    ('from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDSA(hash_algorithm)', ['ECDSA-SIGN']),
    ('from cryptography.hazmat.primitives.asymmetric.padding import OAEP\nOAEP(mgf=mgf, algorithm=sha256, label=None)', ['RSA-ENCRYPT']),
    ('from cryptography.hazmat.primitives.ciphers.algorithms import AES128\nAES128(key)', ['AES-128']),
    ('from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as Key\nKey.generate()', ['ECDH']),
    ('from Cryptodome.Hash import MD5 as digest\ndigest.new(data)', ['WEAK-HASH']),
    ('import jwt\njwt.encode(data, key, "PS384")', ['RSA-SIGN']),
    ('import jwt\njwt.encode(data, key, "RS256", headers={"alg": "HS256"})', []),
    ('import jwt\njwt.encode(data, key, "HS256", headers={"alg": "ES256"})', ['ECDSA-SIGN']),
    ('from jose import jwt as tokens\ntokens.decode(token, key, ["RS256", "ES256"])', ['ECDSA-SIGN', 'RSA-SIGN']),
    ('import jwt\nclient = jwt.PyJWT()\nclient.encode(data, key, algorithm="RS512")', ['RSA-SIGN']),
    ('import jwt\nalgorithm = "RS256"\nalgorithm = "HS256"\njwt.encode(data, key, algorithm=algorithm)', []),
    ('import jwt\nmessage = {"algorithm": "RS256"}', []),
])
def test_contextual_api_detection(tmp_path, source, expected):
    result = scan(tmp_path, source)
    assert result.status == 'complete'
    assert sorted(f.rule_id for f in result.findings) == expected


@pytest.mark.parametrize('source,lines', [
    ('import hashlib\ndef f():\n    hashlib.md5(data)\n    hashlib = custom\nhashlib.md5(data)', [5]),
    ('import hashlib\ndef f():\n    import hashlib as h\n    h.md5(data)\nhashlib.sha1(data)', [4, 5]),
    ('import hashlib\ndef f(h):\n    return h.md5(data)\nhashlib.md5(data)', [4]),
    ('import hashlib\nclass C:\n    hashlib = custom\n    def f(self):\n        return hashlib.md5(data)', [5]),
    ('class C:\n    import hashlib\n    def f(self):\n        return hashlib.md5(data)', []),
    ('import hashlib\n[hashlib.md5(data) for hashlib in objects]\nhashlib.md5(data)', [3]),
    ('import hashlib\nfor hashlib in objects:\n    hashlib.md5(data)', []),
    ('import hashlib\nwith factory() as hashlib:\n    hashlib.md5(data)', []),
    ('import hashlib\nf = lambda hashlib: hashlib.md5(data)\nhashlib.md5(data)', [3]),
    ('import hashlib\nif flag:\n    hashlib = custom\nelse:\n    hashlib.md5(data)', [5]),
    ('import hashlib\nhashlib.md5 = custom\nhashlib.md5(data)', []),
    ('from . import hashlib\nhashlib.md5(data)', []),
])
def test_scope_and_shadowing(tmp_path, source, lines):
    result = scan(tmp_path, source)
    assert result.status == 'complete'
    assert [f.line for f in result.findings] == lines


def test_structural_fingerprints_ignore_comments_and_formatting(tmp_path):
    first = scan(tmp_path, 'import jwt\njwt.encode(payload, key, algorithm="RS256") # old example\n').findings[0]
    second = scan(tmp_path, '# changed comment\nimport jwt\njwt.encode(\n    payload, key,\n    algorithm="RS256"\n) # new example\n').findings[0]
    assert first.fingerprint == second.fingerprint
    assert first.line == 2 and second.line == 3
    third = scan(tmp_path, 'import jwt\njwt.encode(payload, key, algorithm="ES256")').findings[0]
    assert third.fingerprint != first.fingerprint


def test_constant_algorithm_change_changes_fingerprint(tmp_path):
    first = scan(tmp_path, 'import jwt\nALG="RS256"\njwt.encode(payload, key, algorithm=ALG)').findings[0]
    second = scan(tmp_path, 'import jwt\nALG="RS512"\njwt.encode(payload, key, algorithm=ALG)').findings[0]
    assert first.fingerprint != second.fingerprint


def test_unknown_values_do_not_make_fingerprints_process_dependent(tmp_path):
    source = 'import jwt\njwt.decode(token, key, algorithms=["RS256", dynamic_algorithm])'
    first = scan(tmp_path, source).findings[0]
    second = scan(tmp_path, source).findings[0]
    assert first.fingerprint == second.fingerprint
    from liquid_pqc.python_scan import analyze_python
    assert 'object at 0x' not in analyze_python(source)[0].evidence


def test_real_private_key_not_hidden_in_examples(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption()).decode()
    result = scan(tmp_path, '"""' + pem + '"""')
    assert [f.rule_id for f in result.findings] == ['PEM-RSA-KEY']
    assert result.findings[0].snippet == '[private key redacted]'
    assert scan(tmp_path, 'example = "-----BEGIN RSA PRIVATE KEY-----"').findings == []


def test_executable_examples_are_scanned_without_running_them(tmp_path):
    directory = tmp_path / 'examples'; directory.mkdir()
    marker = tmp_path / 'executed'
    (directory / 'demo.py').write_text(f'from pathlib import Path\nPath({str(marker)!r}).touch()\nimport missing_dependency\nimport hashlib\nhashlib.md5(data)\n')
    result = scan_code(str(tmp_path))
    assert [f.rule_id for f in result.findings] == ['WEAK-HASH']
    assert not marker.exists()
    assert result.python_files_scanned == 1


def test_mixed_python_and_text_coverage(tmp_path):
    (tmp_path / 'app.py').write_text('# hashlib.md5(data)\n')
    (tmp_path / 'config.json').write_text('{"algorithm": "RS256"}')
    result = scan_code(str(tmp_path))
    assert result.python_files_scanned == 1 and result.text_files_scanned == 1
    assert [f.file for f in result.findings] == ['config.json']


def test_old_text_baseline_profile_rejected(tmp_path, capsys):
    import hashlib
    from liquid_pqc.code_scan import RULES, EXTENSIONS, SKIP_DIRS, MAX_FILE_BYTES
    from liquid_pqc.reporting import FINGERPRINT_VERSION, make_baseline
    result = scan(tmp_path, 'import hashlib\nhashlib.md5(data)')
    baseline = make_baseline(result.findings)
    old_profile = {'rules': [(r.id, r.severity, r.pattern.pattern, r.pattern.flags) for r in RULES],
                   'extensions': sorted(EXTENSIONS), 'skip_dirs': sorted(SKIP_DIRS),
                   'max_file_bytes': MAX_FILE_BYTES, 'fingerprint_version': FINGERPRINT_VERSION}
    baseline['scan_profile'] = hashlib.sha256(json.dumps(old_profile, sort_keys=True).encode()).hexdigest()
    path = tmp_path / 'baseline.json'; path.write_text(json.dumps(baseline))
    assert main(['--path', str(tmp_path), '--baseline', str(path), '--fail-on-new']) == 2
    assert 'scan profile' in capsys.readouterr().err


def test_literal_unreachable_example_is_not_executable_use(tmp_path):
    result = scan(tmp_path, 'import hashlib\nif False:\n    hashlib.md5(data)\nelse:\n    hashlib.sha256(data)')
    assert result.findings == []
    result = scan(tmp_path, 'import hashlib\nif True:\n    hashlib.md5(data)')
    assert [f.rule_id for f in result.findings] == ['WEAK-HASH']


def test_python_encoding_cookie_is_respected(tmp_path):
    (tmp_path / 'legacy.py').write_bytes('# coding: latin-1\nimport hashlib\nlabel="caf\xe9"\nhashlib.md5(data)'.encode('latin-1'))
    result = scan_code(str(tmp_path))
    assert result.status == 'complete'
    assert [f.rule_id for f in result.findings] == ['WEAK-HASH']


def test_invalid_python_encoding_is_inconclusive(tmp_path):
    (tmp_path / 'legacy.py').write_bytes(b'# coding: unavailable-encoding\nimport hashlib\nhashlib.md5(data)')
    result = scan_code(str(tmp_path))
    assert result.status == 'inconclusive' and result.python_files_scanned == 0


def test_redefined_import_does_not_resolve_inside_recursive_function(tmp_path):
    result = scan(tmp_path, 'from hashlib import md5\ndef md5(data):\n    return md5(data)\nmd5(data)')
    assert result.findings == []


def test_default_argument_uses_previous_import_binding(tmp_path):
    result = scan(tmp_path, 'from hashlib import md5\ndef md5(data=md5(b"")):\n    return data')
    assert [(f.rule_id, f.line) for f in result.findings] == [('WEAK-HASH', 2)]
