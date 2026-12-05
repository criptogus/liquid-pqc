import json
from pathlib import Path
from unittest.mock import patch

import pytest
from jsonschema import Draft7Validator

from liquid_pqc.cli import main, build_cbom
from liquid_pqc.code_scan import scan_path
from liquid_pqc.tls_scan import TlsResult


@pytest.mark.parametrize('kind', ['missing', 'empty', 'unsupported', 'file'])
def test_unexamined_path_cannot_pass(tmp_path, capsys, kind):
    root = tmp_path
    if kind == 'missing': root = tmp_path / 'missing'
    if kind == 'unsupported': (tmp_path / 'note.txt').write_text('hello')
    if kind == 'file':
        root = tmp_path / 'file.py'
        root.write_text('x = 1')
    assert main(['--path', str(root), '--json', '--fail-under', '60']) == 2
    result = json.loads(capsys.readouterr().out)
    assert result['score'] is None and result['grade'] is None


def test_tls_error_cannot_pass_ci(capsys):
    with patch('liquid_pqc.cli.scan_host', return_value=TlsResult(host='example.invalid', error='timeout')):
        assert main(['--site', 'example.invalid', '--json', '--fail-under', '60']) == 2
    assert json.loads(capsys.readouterr().out)['score'] is None


def test_dotenv_and_multiline_rsa(tmp_path):
    (tmp_path / '.env').write_text('ALG="RS256"\n')
    (tmp_path / 'keys.py').write_text('from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=2048\n)\n')
    found = scan_path(str(tmp_path))
    assert {(f.rule_id, f.file, f.line) for f in found} >= {('RSA-SIGN', '.env', 1), ('RSA-KEYGEN', 'keys.py', 2)}


def test_cbom_schema_and_occurrences(tmp_path):
    (tmp_path / 'tokens.py').write_text('import jwt\njwt.encode(payload, key, algorithm="RS256")\njwt.encode(payload, key, algorithm="RS256")\n')
    findings = scan_path(str(tmp_path))
    bom = build_cbom(None, findings)
    schema = json.loads((Path(__file__).parent / 'schemas/bom-1.6.schema.json').read_text())
    Draft7Validator(schema).validate(bom)
    assert sum(len(c['evidence']['occurrences']) for c in bom['components']) == 2


def test_partial_scan_disables_grade_and_cbom(tmp_path, capsys):
    from liquid_pqc.code_scan import MAX_FILE_BYTES
    (tmp_path / 'good.py').write_text('x = 1')
    (tmp_path / 'large.py').write_bytes(b' ' * (MAX_FILE_BYTES + 1))
    cbom = tmp_path / 'out.json'
    assert main(['--path', str(tmp_path), '--json', '--cbom', str(cbom)]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out['score'] is None
    assert out['coverage']['files_scanned'] == 1
    assert out['coverage']['files_eligible'] == 2
    assert not cbom.exists()


def test_read_error_is_reported(tmp_path):
    from liquid_pqc.code_scan import scan_code
    (tmp_path / 'denied.py').write_text('x=1')
    with patch('builtins.open', side_effect=PermissionError('denied')):
        result = scan_code(str(tmp_path))
    assert result.status == 'inconclusive'
    assert result.files_scanned == 0
    assert any('denied.py' in e for e in result.errors)


def test_complete_clean_scan_keeps_numeric_grade(tmp_path, capsys):
    (tmp_path / 'app.py').write_text('print("hello")')
    assert main(['--path', str(tmp_path), '--json']) == 0
    out = json.loads(capsys.readouterr().out)
    assert out['status'] == 'complete' and out['score'] == 100
    assert out['coverage']['files_scanned'] == 1


def test_all_rule_families_and_tls_cbom_validate():
    from liquid_pqc.code_scan import RULES, CodeFinding
    findings = [CodeFinding(r.id, r.severity, r.title, r.fix, 'sample.py', i + 1, 'redacted')
                for i, r in enumerate(RULES)]
    tls = TlsResult(host='localhost', cert_algorithm='RSA', pq_hybrid_group='X25519MLKEM768')
    schema = json.loads((Path(__file__).parent / 'schemas/bom-1.6.schema.json').read_text())
    errors = list(Draft7Validator(schema).iter_errors(build_cbom(tls, findings)))
    assert not errors, [(e.json_path, e.message) for e in errors]


def test_cbom_write_failure_returns_operational_error(tmp_path, capsys):
    (tmp_path / 'good.py').write_text('x=1')
    assert main(['--path', str(tmp_path), '--cbom', str(tmp_path / 'missing/out.json')]) == 2
    assert 'Failed to write CBOM' in capsys.readouterr().err


def test_combined_partial_scan_cannot_inherit_tls_grade(tmp_path, capsys):
    tls = TlsResult(host='example.invalid', status='complete', pq_hybrid_group='X25519MLKEM768')
    with patch('liquid_pqc.cli.scan_host', return_value=tls):
        assert main(['--site', 'example.invalid', '--path', str(tmp_path), '--json']) == 2
    assert json.loads(capsys.readouterr().out)['score'] is None


def test_named_pipe_is_not_opened(tmp_path):
    import os
    from liquid_pqc.code_scan import scan_code
    if not hasattr(os, 'mkfifo'):
        pytest.skip('POSIX named pipes only')
    os.mkfifo(tmp_path / 'pipe.py')
    result = scan_code(str(tmp_path))
    assert result.status == 'inconclusive'
    assert result.files_scanned == 0
    assert any('non-regular' in error for error in result.errors)
