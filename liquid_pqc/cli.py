"""liquid-pqc command line: quantum readiness score for sites and code."""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .code_scan import scan_code
from .tls_scan import scan_host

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
    print(f"\n{BOLD if use_color else ''}Liquid PQC — Prontidão Quântica{RESET if use_color else ''}")
    print("=" * 44)
    print(f"Nota: {letter}  ({score}/100)\n" if score is not None else "Resultado inconclusivo — sem nota.\n")
    if tls:
        if tls.error:
            print(f"Site {tls.host}: análise inconclusiva ({tls.error})\n")
        else:
            print(f"Site {tls.host}: {tls.tls_version}, certificado {tls.cert_algorithm} {tls.cert_key_bits or ''} bits")
            print(f"  Troca de chaves pós-quântica: {tls.pq_hybrid_group or 'não confirmada'}\n")
            for f in tls.findings:
                print(f"  [{_c(f['severity'].upper(), f['severity'], use_color)}] {f['title']}")
                print(f"      → {f['fix']}")
            print()
    if code is not None:
        print(f"Código: {len(code)} ocorrência(s) de criptografia vulnerável")
        by_rule: dict[str, list] = {}
        for f in code:
            by_rule.setdefault(f.rule_id, []).append(f)
        for items in sorted(by_rule.values(), key=lambda x: -PENALTY[x[0].severity]):
            f0 = items[0]
            print(f"  [{_c(f0.severity.upper(), f0.severity, use_color)}] {f0.title} — {len(items)}x")
            for f in items[:3]:
                print(f"      {f.file}:{f.line}  {f.snippet[:90]}")
            if len(items) > 3:
                print(f"      … e mais {len(items) - 3}")
            print(f"      → {f0.fix}")
        print()
    print("-" * 44)
    print("Selo público, report completo e monitoramento mensal:")
    print(f"  {LIQUID_URL}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="liquid-pqc",
                                     description="Mede a prontidão do seu site e código contra computadores quânticos.")
    parser.add_argument("--site", help="domínio para testar, ex.: suaempresa.com.br")
    parser.add_argument("--path", help="pasta do código para varrer")
    parser.add_argument("--json", action="store_true", help="saída em JSON")
    parser.add_argument("--cbom", metavar="ARQUIVO", help="grava o inventário criptográfico (CycloneDX) neste arquivo")
    parser.add_argument("--fail-under", type=int, metavar="N", help="sai com erro se a nota for menor que N (para CI)")
    parser.add_argument("--version", action="version", version=f"liquid-pqc {__version__}")
    parser.add_argument("--openssl", default="openssl", help="executável OpenSSL 3.5+ para TLS PQ")
    parser.add_argument("--cafile", help="arquivo de autoridades certificadoras confiáveis")
    args = parser.parse_args(argv)

    if not args.site and not args.path:
        parser.error("informe --site e/ou --path")

    tls = scan_host(args.site, openssl=args.openssl, cafile=args.cafile) if args.site else None
    scan = scan_code(args.path) if args.path else None
    code = scan.findings if scan else None
    incomplete = bool((tls and (tls.error or tls.status != "complete")) or
                      (scan and scan.status != "complete"))
    severities = [f["severity"] for f in (tls.findings if tls else [])] + [f.severity for f in (code or [])]
    score = None if incomplete else compute_score(severities)

    if args.cbom:
        if incomplete:
            print("CBOM não exportado: análise incompleta.", file=sys.stderr)
        else:
            try:
                with open(args.cbom, "w", encoding="utf-8") as fh:
                    json.dump(build_cbom(tls, code or []), fh, indent=2, ensure_ascii=False)
            except OSError as exc:
                print(f"Falha ao gravar CBOM: {exc}", file=sys.stderr)
                return 2

    if args.json:
        print(json.dumps({"schema_version": "1.1", "status": "inconclusive" if incomplete else "complete",
                          "score": score, "grade": grade(score) if score is not None else None,
                          "coverage": {k: v for k, v in asdict(scan).items() if k != "findings"} if scan else None,
                          "tls": asdict(tls) if tls else None,
                          "code": [asdict(f) for f in code] if code is not None else None,
                          "report_url": LIQUID_URL}, indent=2, ensure_ascii=False))
    else:
        print_report(tls, code, score, sys.stdout.isatty())
        if scan:
            print(f"Cobertura: {scan.files_scanned}/{scan.files_eligible} arquivos elegíveis; "
                  f"{scan.files_skipped} ignorados; {scan.directories_skipped} pastas excluídas.")
            for error in scan.errors:
                print(f"  {error}")

    if incomplete:
        return 2
    if args.fail_under is not None and score < args.fail_under:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
