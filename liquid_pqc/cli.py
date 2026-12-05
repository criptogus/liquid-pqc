"""liquid-pqc command line: quantum readiness score for sites and code."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import uuid
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .code_scan import scan_code
from .tls_scan import scan_host
from .reporting import load_baseline, make_baseline, compare_baseline, build_sarif, write_json

PENALTY = {"high": 25, "medium": 10, "low": 3, "info": 0}
LIQUID_URL = "https://liquidplatform.org/quantum?utm_source=liquid-pqc&utm_medium=cli"


def grade(score: int) -> str:
    for limit, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (20, "E")):
        if score >= limit:
            return letter
    return "F"


def compute_score(severities: list[str]) -> int:
    counts = Counter(severities)
    # Each repeated finding costs less than the first, so one big repo isn't automatically an F
    penalty = sum(PENALTY[s] * min(n, 1) + PENALTY[s] * 0.2 * max(n - 1, 0) for s, n in counts.items())
    return max(0, round(100 - penalty))


def build_cbom(tls, code) -> dict:
    components = {}

    def add(name, primitive, source, line=None, material=False):
        key = (name, primitive, material)
        if key not in components:
            props = ({"assetType": "related-crypto-material",
                      "relatedCryptoMaterialProperties": {"type": "private-key"}} if material else
                     {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive}})
            components[key] = {"type": "cryptographic-asset", "name": name,
                               "cryptoProperties": props, "evidence": {"occurrences": []}}
        occurrence = {"location": source}
        if line is not None:
            occurrence["line"] = line
        if occurrence not in components[key]["evidence"]["occurrences"]:
            components[key]["evidence"]["occurrences"].append(occurrence)

    if tls and tls.cert_algorithm:
        # Public-key type does not establish the certificate's signature algorithm.
        add(tls.cert_algorithm, "unknown", f"tls:{tls.host}")
    if tls and tls.pq_hybrid_group:
        add(tls.pq_hybrid_group, "combiner", f"tls:{tls.host}")
    primitives = {"RSA-KEYGEN": "unknown", "RSA-ENCRYPT": "pke", "ECDH": "key-agree",
                  "ECDSA-SIGN": "signature", "RSA-SIGN": "signature", "WEAK-HASH": "hash",
                  "AES-128": "block-cipher"}
    for finding in code:
        # Rule families remain explicit: textual detection does not establish an exact algorithm.
        add(finding.rule_id, primitives.get(finding.rule_id, "unknown"), finding.file,
            finding.line, material=finding.rule_id == "PEM-RSA-KEY")
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(),
                     "tools": [{"name": "liquid-pqc", "version": __version__}]},
        "components": list(components.values()),
    }


COLORS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[32m"}
RESET, BOLD = "\033[0m", "\033[1m"


def _c(text: str, sev: str, use_color: bool) -> str:
    return f"{COLORS[sev]}{text}{RESET}" if use_color else text


def print_report(tls, code, score: int | None, use_color: bool) -> None:
    letter = grade(score) if score is not None else None
    print(f"\n{BOLD if use_color else ''}Liquid PQC — Quantum Readiness{RESET if use_color else ''}")
    print("=" * 44)
    print(f"Grade: {letter}  ({score}/100)\n" if score is not None else "Inconclusive result — no grade.\n")
    if tls:
        if tls.error:
            print(f"Site {tls.host}: inconclusive scan ({tls.error})\n")
        else:
            print(f"Site {tls.host}: {tls.tls_version}, certificate {tls.cert_algorithm} {tls.cert_key_bits or ''} bits")
            print(f"  Post-quantum key exchange: {tls.pq_hybrid_group or 'not confirmed'}\n")
            for f in tls.findings:
                print(f"  [{_c(f['severity'].upper(), f['severity'], use_color)}] {f['title']}")
                print(f"      → {f['fix']}")
            print()
    if code is not None:
        print(f"Code: {len(code)} occurrence(s) of vulnerable cryptography")
        by_rule: dict[str, list] = {}
        for f in code:
            by_rule.setdefault(f.rule_id, []).append(f)
        for items in sorted(by_rule.values(), key=lambda x: -PENALTY[x[0].severity]):
            f0 = items[0]
            print(f"  [{_c(f0.severity.upper(), f0.severity, use_color)}] {f0.title} — {len(items)}x")
            for f in items[:3]:
                print(f"      {f.file}:{f.line}  {f.snippet[:90]}")
            if len(items) > 3:
                print(f"      … and {len(items) - 3} more")
            print(f"      → {f0.fix}")
        print()
    print("-" * 44)
    print("Public badge, full report and monthly monitoring:")
    print(f"  {LIQUID_URL}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="liquid-pqc",
                                     description="Measures how ready your website and code are for quantum computers.")
    parser.add_argument("--site", help="domain to test, e.g. yourcompany.com")
    parser.add_argument("--path", help="code folder to scan")
    parser.add_argument("--json", action="store_true", help="output as JSON")
    parser.add_argument("--cbom", metavar="FILE", help="write the cryptographic inventory (CycloneDX) to this file")
    parser.add_argument("--fail-under", type=int, metavar="N", help="exit with an error if the score is below N (for CI)")
    parser.add_argument("--version", action="version", version=f"liquid-pqc {__version__}")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5+ executable for PQ TLS")
    parser.add_argument("--cafile", help="trusted certificate authorities file")
    parser.add_argument("--baseline", metavar="FILE", help="compare code risks with a reviewed baseline")
    parser.add_argument("--write-baseline", metavar="FILE", help="save a baseline from a complete code scan")
    parser.add_argument("--fail-on-new", action="store_true", help="exit 1 for new code risks (requires --baseline)")
    parser.add_argument("--sarif", metavar="FILE", help="export all code findings as SARIF 2.1.0")
    parser.add_argument("--sarif-root", metavar="DIR", help="repository root for SARIF paths (default: current directory)")
    args = parser.parse_args(argv)

    if not args.site and not args.path:
        parser.error("provide --site and/or --path")

    if (args.baseline or args.write_baseline or args.sarif) and not args.path:
        parser.error("baseline and SARIF options require --path; they describe code risks only")
    if args.fail_on_new and not args.baseline:
        parser.error("--fail-on-new requires --baseline")
    if args.baseline and args.write_baseline:
        parser.error("compare and write baselines in separate invocations")
    if args.sarif_root and not args.sarif:
        parser.error("--sarif-root requires --sarif")
    outputs = [p for p in (args.sarif, args.write_baseline, args.cbom) if p]
    resolved_outputs = [Path(p).resolve() for p in outputs]
    if len(set(resolved_outputs)) != len(resolved_outputs):
        parser.error("output files must have distinct paths")
    if args.baseline and Path(args.baseline).resolve() in resolved_outputs:
        parser.error("an output cannot overwrite the input baseline")
    baseline = None
    try:
        if args.baseline:
            baseline = load_baseline(args.baseline)
        if args.sarif:
            Path(args.path).resolve().relative_to(Path(args.sarif_root or Path.cwd()).resolve())
    except (OSError, ValueError) as exc:
        print(f"Invalid baseline or SARIF scope: {exc}", file=sys.stderr)
        return 2

    tls = scan_host(args.site, openssl=args.openssl, cafile=args.cafile) if args.site else None
    scan = scan_code(args.path, exclude_files=outputs + ([args.baseline] if args.baseline else [])) if args.path else None
    code = scan.findings if scan else None
    incomplete = bool((tls and (tls.error or tls.status != "complete")) or
                      (scan and scan.status != "complete"))
    severities = [f["severity"] for f in (tls.findings if tls else [])] + [f.severity for f in (code or [])]
    score = None if incomplete else compute_score(severities)

    comparison, states = (None, None)
    if not incomplete:
        try:
            if baseline is not None:
                comparison, states = compare_baseline(code, baseline)
            if args.sarif:
                write_json(args.sarif, build_sarif(code, args.path, args.sarif_root or str(Path.cwd()), states))
            if args.cbom:
                write_json(args.cbom, build_cbom(tls, code or []))
            if args.write_baseline:
                write_json(args.write_baseline, make_baseline(code))
        except (OSError, ValueError) as exc:
            print(f"Failed to write CBOM, baseline or SARIF: {exc}", file=sys.stderr)
            return 2
    elif outputs:
        print("Reports not exported: incomplete scan.", file=sys.stderr)

    if args.json:
        print(json.dumps({"schema_version": "1.2", "status": "inconclusive" if incomplete else "complete",
                          "baseline": comparison,
                          "score": score, "grade": grade(score) if score is not None else None,
                          "coverage": {k: v for k, v in asdict(scan).items() if k != "findings"} if scan else None,
                          "tls": asdict(tls) if tls else None,
                          "code": [asdict(f) for f in code] if code is not None else None,
                          "report_url": LIQUID_URL}, indent=2, ensure_ascii=False))
    else:
        print_report(tls, code, score, sys.stdout.isatty())
        if comparison is not None:
            print(f"Baseline: {comparison['new']} new, {comparison['unchanged']} unchanged, "
                  f"{comparison['absent']} not observed in this scan.")
        if scan:
            print(f"Coverage: {scan.files_scanned}/{scan.files_eligible} eligible files; "
                  f"{scan.files_skipped} skipped; {scan.directories_skipped} excluded directories.")
            print(f"Analysis: {scan.python_files_scanned} Python AST files; "
                  f"{scan.javascript_files_scanned} JavaScript AST files; "
                  f"{scan.typescript_files_scanned} TypeScript AST files; "
                  f"{scan.text_files_scanned} text-pattern files.")
            for error in scan.errors:
                print(f"  {error}")

    if incomplete:
        return 2
    if args.fail_on_new and comparison["new"]:
        return 1
    if args.fail_under is not None and score < args.fail_under:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
