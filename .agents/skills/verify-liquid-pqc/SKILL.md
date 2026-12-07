---
name: verify-liquid-pqc
description: Validate scanner changes, real hybrid TLS interoperability and distribution packaging before opening or updating a PR.
---

Use the repository's existing `scripts/validate.py`; do not replace it with a parallel harness.

1. Install the project with its `test` extra in an isolated Python environment.
2. Provide an explicit OpenSSL executable supporting X25519MLKEM768 and SecP256r1MLKEM768.
3. Run `python scripts/validate.py --openssl /path/to/openssl --output /path/to/report.json` from this repository.
4. Confirm the installed-wheel baseline/SARIF flow also passed: existing risks stay visible, new risks return 1, and incomplete scans return 2 without replacing exports. Validate SARIF against the vendored schema and retain repository-relative locations.
5. For Python detection changes, confirm the installed-wheel AST precision check passes. Keep positive API/alias cases, negative comment/example/shadowing cases, syntax-error handling, and baseline-profile invalidation covered. Update PYTHON_ANALYSIS_VERSION when changing analysis semantics.
6. For JavaScript/TypeScript changes, confirm the installed-wheel JS/TS AST check passes, including TSX and syntax failures. Cover aliases, lexical shadowing, examples/comments, real keys, stable baseline identities and SARIF locations. Update JAVASCRIPT_ANALYSIS_VERSION for semantic changes and PARSER_PROFILE with any pinned dependency changes. Parser upgrades must pass the entire Python version matrix. For WebCrypto/jose, run the installed-wheel operation check and cover argument positions, browser-global shadowing, actual fluent terminal calls versus header-only examples, mutation invalidation, and algorithm allowlists. Do not infer AES key size from AES-CTR counter length. For staged builders, also run the installed-wheel staged check and cover shared alias identity, ordered setters, disjoint protected/unprotected headers, terminal locations, escaped state, and ambiguous control flow. For GeneralSign/GeneralEncrypt, run the installed-wheel general-builder check; verify parent/entry isolation, handle delegation, whole-operation invalidation, consistent enc/b64 values, multi-recipient restrictions, and entry-sensitive fingerprints. For key-management/crit changes, run the installed-wheel parameters/crit check; cover option placement, protected extension requirements, byte-constructor shadowing, parameter-family constraints, nested escapes and configuration-sensitive fingerprints.
For key provenance changes, also require the installed-wheel key-propagation check. Cover awaited generation, private/public distinctions, ECDH curve agreement, aliases/destructuring, nested escapes, incompatible siblings, and stable fingerprints. Do not infer keys from names or example JWKs.

7. Read the aggregate report. Exit 0 means checks passed; 1 means checks failed; 2 means runner failure. Empty collections and skipped tests must not qualify as success.
8. Inspect the diff for unsupported security claims, lost coverage/evidence and privacy regressions. Tests do not replace semantic review or authorize publication.
9. Record the actual test count, packaging result, OpenSSL version and limitations in the PR. Check remote CI on the final commit.

The runner uses generated local certificates and local servers, never a public site. A real PQ handshake with verified hostname and trust is required. Do not disable trust validation, silently skip unavailable OpenSSL capabilities or interpret execution failures as a passing readiness grade.


For TLS compatibility changes, preserve trust, hostname/IP verification, timeouts,
protocol/certificate evidence, and inconclusive handling. Run real TLS 1.2, TLS 1.3,
classical-only and hybrid fixtures, including the regression that disables Python's
TLS context. Validate GitHub-installed artifacts with `scripts/verify_installed.py`
and an explicit expected commit using matching copied tests outside the checkout.
For the Apple LibreSSL regression, run both the actual Apple Python 3.9 environment
and a modern OpenSSL-linked Python; record provenance and separate reports. Branch
validation does not establish that main already contains an unmerged fix.


For imported JOSE keys, require the installed-wheel import check and the
GitHub-installed check in both Python environments. Cover actual literal key
material, format/type/curve and key_ops mismatches, oct byte lengths, unresolved
or unawaited imports, examples, shadows, escapes, and private-material redaction
in observations, JSON snippets and exports. Do not treat explicit algorithm hints
on dynamic imports as validated key provenance. Keep the supported format/size
bounds documented and advance the JS analysis profile when semantics change.


For importX509 changes, require the installed-wheel X509 smoke check and validate
GitHub-installed builds on both runtimes. Cover certificate vs SPKI labels, subject
vs issuer key algorithms, v1/v3 parsing, public-only key restrictions, wrong curves,
malformed/oversized/trailing material and algorithm OIDs. Certificate parsing is
key extraction, not chain, signature, expiry, hostname or usage-extension trust
validation. Keep this distinction explicit in tests and documentation.
