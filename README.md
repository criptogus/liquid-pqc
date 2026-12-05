# Liquid PQC

**Are your website and your code ready for quantum computers?** Find out in 1 minute, for free.

Liquid PQC is an open source post-quantum readiness scanner. It checks whether your website already uses post-quantum key exchange and scans your code for cryptography that a quantum computer will break (RSA, ECDSA, ECDH, Diffie-Hellman). At the end, you get an A–F grade and a list of what to replace.

```bash
pip install git+https://github.com/criptogus/liquid-pqc
liquid-pqc --site yourcompany.com --path .
```

For `--site`, install OpenSSL 3.5+ with hybrid group support (or select the
executable with `--openssl`). Code scanning does not need this backend.

## Why this matters now

- **Harvest now, decrypt later.** Data captured today (contracts, health, financial records) can be decrypted once quantum computers arrive.
- **The standards already exist.** NIST published ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in 2024.
- **Large customers will ask for it.** Post-quantum readiness is making its way into vendor security audits.

## What it checks

| Check | How |
| --- | --- |
| Post-quantum key exchange on the website | Performs a real TLS 1.3 handshake offering only `X25519MLKEM768` / `SecP256r1MLKEM768` and checks whether the server accepts it |
| TLS version and certificate | Certificate algorithm and key size |
| Code | RSA, ECDH/DH, ECDSA, JWT RS256/ES256, MD5/SHA-1, AES-128 and private keys committed to the repository (Python, JS/TS, Java, Go, Ruby, PHP, C#, configs) |
| Cryptographic inventory | `--cbom file.json` generates a CBOM in the CycloneDX 1.6 format |

Nothing leaves your machine: the code scan is 100% local.

## Usage

```bash
liquid-pqc --site yourcompany.com            # website only
liquid-pqc --path ./my-project               # code only
liquid-pqc --path . --json                   # machine-readable output
liquid-pqc --path . --cbom cbom.json         # cryptographic inventory
liquid-pqc --path . --fail-under 60          # fail CI if the score is too low
```

### In GitHub Actions

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install git+https://github.com/criptogus/liquid-pqc
- run: liquid-pqc --path . --fail-under 60
```

## How to migrate (summary)

1. **Traffic (TLS):** enable `X25519MLKEM768`. Cloudflare and other CDNs already do; on your own servers use OpenSSL 3.5+.
2. **Key exchange in your app:** hybrid mode X25519 + ML-KEM-768 with [liboqs](https://github.com/open-quantum-safe/liboqs) or Bouncy Castle.
3. **Signatures:** plan for ML-DSA, starting with long-lived ones (contracts, firmware, documents).
4. **Symmetric crypto and hashing:** AES-256 and SHA-256+ are already considered safe.

We don't invent our own algorithms: we only recommend NIST standards and audited libraries.

## Badge and monitoring

The scanner is and will remain free. For a **public "Quantum Ready" badge**, a full report with a prioritized migration plan, and monthly monitoring, use [Liquid Cybersecurity](https://liquidplatform.org/quantum?utm_source=github&utm_medium=readme).

## Limitations

- The code scan uses text patterns: there may be false positives, and it does not cover every library.
- ML-DSA certificates are not yet accepted by browsers, so a classical certificate is a low-severity warning, not a failure.

Contributions are welcome. Licensed under Apache 2.0.

## Reliability and automation

Results are **triage within the examined scope**, not readiness certification.
A grade is calculated only when all requested scans complete. An invalid directory,
no eligible files, unreadable/oversized eligible files or an inconclusive TLS probe
produce `score: null`, `grade: null` and exit **2**. JSON (`schema_version: "1.1"`)
includes `status` and `coverage`, with counts, exclusions and errors. `code` remains
the findings list. Dependency/build directories and unsupported extensions are
outside the scan scope and counted as exclusions. No findings does not establish
that quantum-vulnerable cryptography is absent.

Exit codes: **0** scan complete and policy satisfied; **1** grade below
`--fail-under`; **2** operational error or inconclusive scan. CBOM export is blocked
for incomplete scans. The CBOM contains detected rule families, all their occurrences
and TLS evidence; it is not an exhaustive inventory of cryptographic algorithms.

### TLS backend

Website scanning requires **OpenSSL 3.5+** with both hybrid groups available.
It does not construct TLS messages or keys manually. A positive result requires a
complete TLS 1.3 handshake, chain validation, hostname/IP verification and the
selected group.

```bash
liquid-pqc --site example.com --openssl /path/to/openssl
liquid-pqc --site https://internal.example:8443 --cafile internal-ca.pem
```

Missing/old backends, timeouts, trust failures and invalid responses are
**inconclusive**, not evidence of missing PQ support. Attempts appear in `tls.probes`.
An explicit rejection only establishes that the attempt was rejected. A connection
with a forced group confirms support, not ordinary client preference. Website scans
connect to the target; source code is analyzed locally.

### Validating changes

```bash
python -m pip install '.[test]'
python scripts/validate.py --openssl /path/to/openssl --output validation-report.json
```

The command requires tests without skips, real local handshakes with both hybrid
groups, CBOM schema validation and wheel installation/smoke tests. The report
aggregates results; exit 0 requires all checks to pass. CI also covers Python 3.9,
3.12 and 3.14 without relying on a public website.
