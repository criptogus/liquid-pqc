import json
from pathlib import Path

from liquid_pqc.cli import main


def test_baseline_tracks_new_duplicates_and_line_moves(tmp_path, capsys):
    source = tmp_path / 'src'; source.mkdir()
    code = source / 'app.py'; code.write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")\n')
    baseline = tmp_path / 'baseline.json'
    assert main(['--path', str(source), '--write-baseline', str(baseline), '--json']) == 0
    capsys.readouterr()
    code.write_text('\n\nimport jwt; jwt.encode(payload, key, algorithm="RS256")\n')
    args = ['--path', str(source), '--baseline', str(baseline), '--fail-on-new', '--json']
    assert main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result['baseline']['new'] == 0 and result['baseline']['unchanged'] == 1
    code.write_text('\nimport jwt; jwt.encode(payload, key, algorithm="RS256")\nimport jwt; jwt.encode(payload, key, algorithm="RS256")\n')
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)['baseline']['new'] == 1


def test_sarif_has_repository_relative_uri_and_fingerprints(tmp_path, capsys):
    from jsonschema import Draft7Validator
    source = tmp_path / 'src'; source.mkdir()
    (source / 'my file.py').write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")\n')
    output = tmp_path / 'scan.sarif'
    assert main(['--path', str(source), '--sarif', str(output), '--sarif-root', str(tmp_path)]) == 0
    sarif = json.loads(output.read_text())
    schema = json.loads((Path(__file__).parent / 'schemas/sarif-2.1.0.json').read_text())
    assert not list(Draft7Validator(schema).iter_errors(sarif))
    result = sarif['runs'][0]['results'][0]
    assert result['locations'][0]['physicalLocation']['artifactLocation']['uri'] == 'src/my%20file.py'
    assert result['locations'][0]['physicalLocation']['region']['startLine'] == 1
    assert result['partialFingerprints']
    assert 'snippet' not in json.dumps(result)


def baseline_for(source, path):
    from liquid_pqc.code_scan import scan_code
    from liquid_pqc.reporting import make_baseline, write_json
    write_json(str(path), make_baseline(scan_code(str(source)).findings))


def test_removed_changed_and_renamed_findings(tmp_path, capsys):
    source = tmp_path / 'src'; source.mkdir()
    code = source / 'app.py'; code.write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")\n')
    baseline = tmp_path / 'baseline.json'; baseline_for(source, baseline)
    args = ['--path', str(source), '--baseline', str(baseline), '--json', '--fail-on-new']
    code.write_text('print("hello")\n')
    assert main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result['baseline'] == {'new': 0, 'unchanged': 0, 'absent': 1}
    code.write_text('import jwt; jwt.encode(payload, key, algorithm="RS512")\n')
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)['baseline']['new'] == 1
    code.write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")\n'); code.rename(source / 'renamed.py')
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)['baseline']['new'] == 1


def test_baseline_does_not_hide_existing_risks_in_sarif_or_score(tmp_path, capsys):
    source = tmp_path / 'src'; source.mkdir()
    code = source / 'app.py'; code.write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")\n')
    baseline = tmp_path / 'baseline.json'; baseline_for(source, baseline)
    code.write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")\njwt.encode(payload, key, algorithm="ES256")\n')
    output = tmp_path / 'scan.sarif'
    assert main(['--path', str(source), '--baseline', str(baseline), '--fail-on-new', '--sarif', str(output),
                 '--sarif-root', str(tmp_path), '--json']) == 1
    report = json.loads(capsys.readouterr().out)
    assert report['score'] < 100
    results = json.loads(output.read_text())['runs'][0]['results']
    assert {r['baselineState'] for r in results} == {'new', 'unchanged'}
    assert len(results) == 2
    assert all(r['partialFingerprints']['primaryLocationLineHash'] for r in results)


def test_invalid_baselines_fail_closed(tmp_path, capsys):
    source = tmp_path / 'src'; source.mkdir(); (source / 'app.py').write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")')
    baseline = tmp_path / 'baseline.json'
    args = ['--path', str(source), '--baseline', str(baseline), '--fail-on-new']
    assert main(args) == 2  # Missing file.
    for invalid in ('{broken', '[]', '{}', '{"format": "other"}'):
        baseline.write_text(invalid)
        assert main(args) == 2
    baseline_for(source, baseline)
    original = json.loads(baseline.read_text())
    for key, value in [('version', 99), ('scan_profile', 'obsolete'), ('findings', [{}]), ('findings', original['findings'] * 2)]:
        baseline.write_text(json.dumps(dict(original, **{key: value})))
        assert main(args) == 2


def test_incomplete_scan_never_rewrites_baseline_or_sarif(tmp_path, capsys):
    source = tmp_path / 'src'; source.mkdir()
    baseline, sarif = tmp_path / 'baseline.json', tmp_path / 'out.sarif'
    baseline.write_text('existing baseline'); sarif.write_text('existing report')
    assert main(['--path', str(source), '--write-baseline', str(baseline), '--sarif', str(sarif),
                 '--sarif-root', str(tmp_path), '--json']) == 2
    assert baseline.read_text() == 'existing baseline' and sarif.read_text() == 'existing report'
    assert json.loads(capsys.readouterr().out)['baseline'] is None


def test_clean_baseline_valid_but_empty_scan_invalid(tmp_path, capsys):
    source = tmp_path / 'src'; source.mkdir(); (source / 'app.py').write_text('print("hello")')
    baseline = source / 'baseline.json'; sarif = source / 'out.sarif'
    assert main(['--path', str(source), '--write-baseline', str(baseline)]) == 0
    assert json.loads(baseline.read_text())['findings'] == []
    assert main(['--path', str(source), '--baseline', str(baseline), '--fail-on-new',
                 '--sarif', str(sarif), '--sarif-root', str(tmp_path)]) == 0
    assert json.loads(sarif.read_text())['runs'][0]['results'] == []
    (source / 'app.py').unlink()
    assert main(['--path', str(source), '--baseline', str(baseline), '--fail-on-new', '--sarif', str(sarif),
                 '--sarif-root', str(tmp_path)]) == 2


def test_python_fingerprint_uses_full_call_not_truncated_snippet(tmp_path):
    from liquid_pqc.code_scan import scan_code
    file = tmp_path / 'app.py'
    prefix = 'import jwt; jwt.encode("' + 'x' * 180
    file.write_text(prefix + 'a", key, algorithm="RS256")')
    first = scan_code(str(tmp_path)).findings[0]
    file.write_text(prefix + 'b", key, algorithm="RS256")')
    second = scan_code(str(tmp_path)).findings[0]
    assert first.snippet == second.snippet and first.fingerprint != second.fingerprint


def test_baseline_and_sarif_do_not_export_source_secrets(tmp_path, capsys):
    source = tmp_path / 'src'; source.mkdir()
    (source / 'app.py').write_text('import jwt; jwt.encode(payload, key, algorithm="RS256"); password="synthetic-sensitive-value"\n')
    baseline, sarif = tmp_path / 'baseline.json', tmp_path / 'scan.sarif'
    assert main(['--path', str(source), '--write-baseline', str(baseline), '--sarif', str(sarif),
                 '--sarif-root', str(tmp_path)]) == 0
    assert 'synthetic-sensitive-value' not in baseline.read_text() + sarif.read_text()
    assert 'snippet' not in baseline.read_text() + sarif.read_text()


def test_invalid_option_combinations_and_output_collision(tmp_path):
    import pytest
    for args in (['--path', '.', '--fail-on-new'], ['--site', 'localhost', '--sarif', 'out.sarif'],
                 ['--path', '.', '--baseline', 'x', '--write-baseline', 'x'],
                 ['--path', '.', '--sarif', 'same', '--cbom', 'same'],
                 ['--path', '.', '--baseline', 'same', '--sarif', 'same']):
        with pytest.raises(SystemExit) as error:
            main(args)
        assert error.value.code == 2


def test_external_sarif_scope_and_output_errors(tmp_path):
    source = tmp_path / 'src'; source.mkdir(); (source / 'app.py').write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")')
    assert main(['--path', str(source), '--sarif', str(tmp_path / 'out.sarif'),
                 '--sarif-root', str(tmp_path / 'unrelated')]) == 2
    assert main(['--path', str(source), '--write-baseline', str(tmp_path / 'missing/baseline.json')]) == 2


def test_failed_atomic_write_preserves_existing_file(tmp_path):
    import pytest
    from unittest.mock import patch
    from liquid_pqc.reporting import write_json
    target = tmp_path / 'baseline.json'; target.write_text('original')
    with patch('liquid_pqc.reporting.os.replace', side_effect=PermissionError('denied')):
        with pytest.raises(PermissionError): write_json(str(target), {'new': 'data'})
    assert target.read_text() == 'original'
    assert list(tmp_path.iterdir()) == [target]


def test_sarif_github_result_limit_is_explicit(tmp_path):
    import pytest
    from liquid_pqc.code_scan import scan_code
    from liquid_pqc.reporting import build_sarif
    (tmp_path / 'app.py').write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")')
    finding = scan_code(str(tmp_path)).findings[0]
    with pytest.raises(ValueError, match='25,000'):
        build_sarif([finding] * 25001, str(tmp_path), str(tmp_path))


def test_combined_tls_failure_blocks_new_risk_gate_and_reports(tmp_path, capsys):
    from unittest.mock import patch
    from liquid_pqc.tls_scan import TlsResult
    source = tmp_path / 'src'; source.mkdir(); (source / 'app.py').write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")')
    baseline = tmp_path / 'baseline.json'; baseline_for(source, baseline)
    sarif = tmp_path / 'out.sarif'
    with patch('liquid_pqc.cli.scan_host', return_value=TlsResult(host='localhost', error='timeout')):
        assert main(['--path', str(source), '--site', 'localhost', '--baseline', str(baseline),
                     '--fail-on-new', '--sarif', str(sarif), '--sarif-root', str(tmp_path), '--json']) == 2
    out = json.loads(capsys.readouterr().out)
    assert out['baseline'] is None and out['score'] is None
    assert not sarif.exists()


def test_total_score_gate_remains_independent(tmp_path, capsys):
    source = tmp_path / 'src'; source.mkdir(); (source / 'app.py').write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")')
    baseline = tmp_path / 'baseline.json'; baseline_for(source, baseline)
    assert main(['--path', str(source), '--baseline', str(baseline), '--fail-on-new',
                 '--fail-under', '100', '--json']) == 1
    assert json.loads(capsys.readouterr().out)['baseline']['new'] == 0


def test_malformed_rule_type_is_an_operational_error(tmp_path):
    source = tmp_path / 'src'; source.mkdir(); (source / 'app.py').write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")')
    baseline = tmp_path / 'baseline.json'; baseline_for(source, baseline)
    payload = json.loads(baseline.read_text()); payload['findings'][0]['rule_id'] = []
    baseline.write_text(json.dumps(payload))
    assert main(['--path', str(source), '--baseline', str(baseline), '--fail-on-new']) == 2


def test_symlink_loop_does_not_break_artifact_exclusion(tmp_path):
    from liquid_pqc.code_scan import scan_code
    (tmp_path / 'loop.py').symlink_to('loop.py')
    result = scan_code(str(tmp_path), exclude_files=[tmp_path / 'report.json'])
    assert result.status == 'inconclusive'
    assert any('symbolic link' in error for error in result.errors)
