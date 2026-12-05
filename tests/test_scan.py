import os, json, subprocess, sys
from liquid_pqc.code_scan import scan_path
from liquid_pqc.cli import compute_score, grade, main

FIX = os.path.join(os.path.dirname(__file__), "fixtures")

def test_code_rules_found():
    ids = {f.rule_id for f in scan_path(FIX)}
    assert {"RSA-KEYGEN", "ECDH", "RSA-SIGN", "WEAK-HASH"} <= ids

def test_score_and_grade():
    assert compute_score([]) == 100 and grade(100) == "A"
    assert grade(compute_score(["high", "high", "medium"])) in {"C", "D"}
    assert compute_score(["high"] * 50) >= 0

def test_cli_json_and_cbom(tmp_path, capsys):
    cbom = tmp_path / "cbom.json"
    rc = main(["--path", FIX, "--json", "--cbom", str(cbom), "--fail-under", "101"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["grade"] in "ABCDEF"
    assert json.loads(cbom.read_text())["bomFormat"] == "CycloneDX"
