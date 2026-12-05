"""Portable code baselines and SARIF 2.1.0 exports (no source snippets)."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import tempfile
from urllib.parse import quote

from . import __version__
from .code_scan import RULES, EXTENSIONS, SKIP_DIRS, MAX_FILE_BYTES
from .javascript_scan import JAVASCRIPT_ANALYSIS_VERSION, PARSER_PROFILE
from .python_scan import PYTHON_ANALYSIS_VERSION, CALL_RULES

BASELINE_VERSION = 1
FINGERPRINT_VERSION = 'liquid-pqc/v1'
LEVELS = {'high': 'error', 'medium': 'warning', 'low': 'note', 'info': 'note'}


def scan_profile() -> str:
    profile = {'rules': [(r.id, r.severity, r.pattern.pattern, r.pattern.flags) for r in RULES],
               'extensions': sorted(EXTENSIONS), 'skip_dirs': sorted(SKIP_DIRS),
               'max_file_bytes': MAX_FILE_BYTES, 'fingerprint_version': FINGERPRINT_VERSION,
               'javascript_analysis': JAVASCRIPT_ANALYSIS_VERSION, 'javascript_parser': PARSER_PROFILE,
               'python_analysis': PYTHON_ANALYSIS_VERSION, 'python_calls': CALL_RULES}
    return hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()


def identities(findings) -> list[str]:
    """Count identical observations separately without using changing line numbers."""
    counts = Counter()
    result = []
    for finding in findings:
        if not re.fullmatch(r'[0-9a-f]{64}', finding.fingerprint):
            raise ValueError('Finding is missing a supported source fingerprint; rescan the source')
        counts[finding.fingerprint] += 1
        value = f'{finding.fingerprint}:{counts[finding.fingerprint]}'
        result.append(hashlib.sha256(value.encode()).hexdigest())
    return result


def make_baseline(findings) -> dict:
    return {'format': 'liquid-pqc-baseline', 'version': BASELINE_VERSION,
            'scan_profile': scan_profile(), 'scope': 'code',
            'findings': [{'fingerprint': fp, 'rule_id': f.rule_id, 'file': f.file}
                         for f, fp in zip(findings, identities(findings))]}


def load_baseline(path: str) -> dict:
    with open(path, 'rb') as stream:
        data = stream.read(10_000_001)
    if len(data) > 10_000_000:
        raise ValueError('Baseline exceeds the 10 MB limit')
    baseline = json.loads(data)
    if (not isinstance(baseline, dict) or baseline.get('format') != 'liquid-pqc-baseline' or
            type(baseline.get('version')) is not int or baseline['version'] != BASELINE_VERSION or
            baseline.get('scope') != 'code' or baseline.get('scan_profile') != scan_profile()):
        raise ValueError('Unsupported baseline format or scan profile; review and regenerate the baseline')
    entries = baseline.get('findings')
    if not isinstance(entries, list):
        raise ValueError('Baseline findings must be a list')
    known_rules = {r.id for r in RULES}
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError('Invalid baseline finding')
        fp, file = entry.get('fingerprint'), entry.get('file')
        if (not isinstance(fp, str) or not re.fullmatch(r'[0-9a-f]{64}', fp) or fp in seen or
                not isinstance(entry.get('rule_id'), str) or entry['rule_id'] not in known_rules or
                not isinstance(file, str) or not file or
                PurePosixPath(file).is_absolute() or '..' in PurePosixPath(file).parts or '\\' in file):
            raise ValueError('Invalid or duplicate baseline finding')
        seen.add(fp)
    return baseline


def compare_baseline(findings, baseline: dict) -> tuple[dict, list[str]]:
    current = identities(findings)
    old = {entry['fingerprint'] for entry in baseline['findings']}
    states = ['unchanged' if fp in old else 'new' for fp in current]
    return {'new': states.count('new'), 'unchanged': states.count('unchanged'),
            'absent': len(old - set(current))}, states


def build_sarif(findings, scan_root: str, source_root: str, states=None) -> dict:
    """Use repository-relative escaped URIs; the caller must provide a complete scan."""
    if len(findings) > 25_000:
        raise ValueError("SARIF exceeds the GitHub limit of 25,000 results; narrow the scan scope")
    root, source = Path(scan_root).resolve(), Path(source_root).resolve()
    root.relative_to(source)  # Never silently publish locations outside the checkout.
    if states is not None and len(states) != len(findings):
        raise ValueError('Baseline state count does not match findings')
    rules = [{'id': rule.id, 'name': rule.id,
              'shortDescription': {'text': rule.title},
              'help': {'text': rule.fix},
              'defaultConfiguration': {'level': LEVELS[rule.severity]},
              'properties': {'tags': ['security', 'cryptography', 'post-quantum']}}
             for rule in RULES]
    indices = {rule.id: i for i, rule in enumerate(RULES)}
    results = []
    for index, (finding, fp) in enumerate(zip(findings, identities(findings))):
        relative = (root / finding.file).resolve().relative_to(source).as_posix()
        result = {'ruleId': finding.rule_id, 'ruleIndex': indices[finding.rule_id],
                  'level': LEVELS[finding.severity],
                  'message': {'text': finding.title + '. ' + finding.fix},
                  'locations': [{'physicalLocation': {
                      'artifactLocation': {'uri': quote(relative, safe='/'), 'uriBaseId': '%SRCROOT%'},
                      'region': {'startLine': finding.line}}}],
                  'partialFingerprints': {'primaryLocationLineHash': fp}}
        if states is not None:
            result['baselineState'] = states[index]
        results.append(result)
    return {'$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
            'runs': [{'tool': {'driver': {'name': 'liquid-pqc', 'version': __version__,
                                        'informationUri': 'https://github.com/criptogus/liquid-pqc', 'rules': rules}},
                      'automationDetails': {'id': 'liquid-pqc/code/'},
                      'originalUriBaseIds': {'%SRCROOT%': {'uri': source.as_uri().rstrip('/') + '/'}},
                      'invocations': [{'executionSuccessful': True}], 'results': results}]}


def write_json(path: str, payload: dict) -> None:
    """Replace a report only after serialization and writing both succeed."""
    target = Path(path)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + '\n'
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=target.parent,
                                         prefix='.' + target.name + '.', delete=False) as stream:
            temporary = stream.name
            stream.write(text)
        os.replace(temporary, target)
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)
