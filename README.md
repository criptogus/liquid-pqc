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

- Python, JavaScript and TypeScript files use import-aware syntax-tree analysis; other supported files use text patterns. Both have coverage limits and may produce false positives or miss unsupported APIs.
- ML-DSA certificates are not yet accepted by browsers, so a classical certificate is a low-severity warning, not a failure.

Contributions are welcome. Licensed under Apache 2.0.

## Reliability and automation

Results are **triage within the examined scope**, not readiness certification.
A grade is calculated only when all requested scans complete. An invalid directory,
no eligible files, unreadable/oversized eligible files or an inconclusive TLS probe
produce `score: null`, `grade: null` and exit **2**. JSON (`schema_version: "1.2"`)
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
Both certificate retrieval and PQ probes use the selected executable, including
its trust store (or the explicit `--cafile`). Python builds linked to older LibreSSL
do not need native TLS 1.3 support. It does not construct TLS messages or keys
manually. A positive result requires a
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

## Baseline: fail only on new code risks

Create a baseline after reviewing the current findings, then commit the baseline
alongside your code. Baselines are acceptance records, not proof that existing risks
are safe; changes to them should be reviewed like security policy changes.

```bash
liquid-pqc --path src --write-baseline .liquid-pqc-baseline.json
liquid-pqc --path src --baseline .liquid-pqc-baseline.json --fail-on-new --json
```

`--fail-on-new` returns **1** if any code finding is new, **0** otherwise, and **2**
for an invalid/incompatible baseline or incomplete scan. It requires `--baseline`.
Without `--fail-on-new`, comparison is informational. `--fail-under` still applies to
the **total** score independently; baseline findings never disappear from the scan,
score, CBOM or SARIF. JSON 1.2 adds `baseline: {new, unchanged, absent}` (or null when
comparison was not performed) and a fingerprint on each code finding.

Use the same `--path` scope in each checkout. Paths are relative to that scan root,
so baselines are portable across machines; unrelated projects with identical paths
and code are not distinguished. Fingerprints include the rule, severity, relative
path and analysis evidence, hashed without storing source snippets. Python and JavaScript/TypeScript use structural AST
evidence and resolved algorithm arguments; other files use the full matched source line/text.
Line-number changes do not create new findings. Python and JavaScript/TypeScript formatting/comment-only edits
preserve fingerprints; changed calls, resolved algorithms or renamed files count as
new. For text-pattern files, leading/trailing whitespace is ignored but other source
text changes conservatively count as new. Repeated identical
findings are counted separately; inserting a duplicate marks one occurrence new,
although indistinguishable copies cannot be individually tracked. The underlying
scanner still reports at most one occurrence of each rule per source line.

`absent` means **not observed in the current scope**, not verified remediation.
Changing rules or scan policy invalidates the baseline instead of silently accepting
it. Review and regenerate explicitly. Creating and comparing baselines cannot be
combined in one invocation. An empty findings list is valid only after at least one
eligible file was successfully scanned. Baseline/output files explicitly supplied
to the command are excluded from that code scan and counted as skipped.

Baseline and SARIF cover **code only**. If `--site` is also supplied, its findings
remain in the overall report/score, and an inconclusive TLS scan blocks all exports
and returns 2. Existing output files are preserved when a scan fails; use fresh
artifact paths in CI and never upload after exit 2.

## SARIF for GitHub code scanning

```bash
liquid-pqc --path src --sarif-root . --sarif /tmp/liquid-pqc.sarif
liquid-pqc --path src --baseline .liquid-pqc-baseline.json --fail-on-new \
  --sarif-root . --sarif /tmp/liquid-pqc.sarif
```

`--sarif-root` is the checkout root (defaults to the current working directory).
The scan directory must be inside it. SARIF 2.1.0 includes rule metadata, severity,
remediation guidance, URL-escaped repository-relative file paths, line numbers and
GitHub's `primaryLocationLineHash` fingerprints. The source root is recorded as a
file URI; source snippets, credentials and TLS targets are not exported. All current
code findings are included, with `baselineState` when a baseline is supplied. GitHub
uses its own alert lifecycle; the local `--fail-on-new` policy does not rely on GitHub
interpreting `baselineState`. More than 25,000 results fails explicitly rather than
silently truncating findings.

The repository's `code-scanning.yml` workflow uploads SARIF for the scanner source.
To enforce a reviewed baseline in another repository, use this pattern:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-python@v5
    with:
      python-version: '3.12'
  - run: pip install git+https://github.com/criptogus/liquid-pqc
  - name: Scan and preserve policy outcome
    id: scan
    shell: bash
    run: |
      set +e
      liquid-pqc --path src --baseline .liquid-pqc-baseline.json --fail-on-new \
        --sarif-root . --sarif "$RUNNER_TEMP/liquid-pqc.sarif"
      status=$?
      echo "status=$status" >> "$GITHUB_OUTPUT"
      if [ "$status" -gt 1 ]; then exit "$status"; fi
  - uses: github/codeql-action/upload-sarif@v4
    if: steps.scan.outputs.status == '0' || steps.scan.outputs.status == '1'
    with:
      sarif_file: ${{ runner.temp }}/liquid-pqc.sarif
      category: liquid-pqc
  - name: Enforce new-risk policy
    if: steps.scan.outputs.status == '1'
    run: exit 1
```

The upload step still runs for new risks (exit 1); the final step fails the job.
No baseline is automatically generated or approved in CI. GitHub code scanning must
be available for the repository and the upload token must have the required access.
See [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).

## Python AST precision

Python files are parsed with the running Python interpreter's `ast` module. The
scanner never executes project code or imports project dependencies. It reports
calls resolved to a supported imported API, rather than matching API names anywhere
in the file. Coverage reports distinguish `python_files_scanned` from
`text_files_scanned`.

Supported cases include:

- `cryptography` RSA key generation, OAEP/PKCS1v15 padding, ECDH/ECDSA, X25519/X448,
  DH parameter generation, MD5/SHA-1 and explicit AES128 construction.
- PyCryptodome's `Crypto`/`Cryptodome` RSA generation, RSA padding/signature helpers
  and MD5/SHA-1 construction.
- `hashlib.md5`, `hashlib.sha1` and `hashlib.new` with a known weak algorithm.
- PyJWT and python-jose encode/decode calls with literal or locally resolved algorithm
  arguments, including import aliases, positional arguments and PyJWT header overrides.

Comments, docstrings, unused imports and standalone example strings are not treated
as cryptographic operations. Merely assigning `algorithm = "RS256"` is not a finding;
passing that value to a resolved JWT call is. Parameter/local-variable shadowing,
simple reassignment, class/method boundaries and comprehension scopes are accounted
for. Literal unreachable `if` branches are ignored. Executable files under `examples/`
and `tests/` remain in scope: directory names never suppress risks automatically.
Real parseable RSA/EC private keys embedded in Python string/bytes literals are still
reported, even inside documentation, with redacted snippets. Placeholder PEM headers
are not classified as real keys in Python. Other text-pattern file types retain their existing
text-based PEM detection.

### Coverage boundaries

This is bounded, intrafile static analysis, not whole-program dataflow or runtime
verification. Dynamic imports, wildcard imports, re-exports, arbitrary wrappers,
reflection, complex control flow and algorithms supplied by external configuration
may not resolve. Conditional bindings that disagree are left unresolved rather than
asserting an imported API. Imported names are trusted as declared; local modules
masquerading as standard libraries are not followed. Calls inside defined functions
are examined even if the scanner cannot establish whether the functions run. Finding
an algorithm constructor establishes use, not its business purpose or exploitability.
Languages other than Python and JavaScript/TypeScript, and configuration files, still use regex heuristics, including their comments.

Python syntax/encoding errors (including syntax newer than the scanning runtime)
make the scan **inconclusive**, with no grade or exports. There is no silent regex
fallback for `.py` files. Run a sufficiently recent Python interpreter for your source.

### Existing baselines

The Python analysis policy is part of the baseline scan-profile hash. Baselines made
with the previous text-only scanner are rejected as incompatible. Re-scan, review
the refined findings and explicitly regenerate the baseline; do not automatically
approve the changed inventory. Python fingerprints use AST structure, preserving
identity across comment/formatting edits while changing for relevant call/algorithm
changes. SARIF still points to the actual source call line.


## JavaScript and TypeScript AST precision

Files ending in `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` and `.cts`
use Tree-sitter syntax trees. The scanner never runs Node, imports the inspected
packages, or executes source code. Comments, example strings, regex literals,
TypeScript type-only imports and JSX text do not establish crypto usage. Real
parseable RSA/EC private keys embedded in strings or static templates remain
findings and have redacted snippets. Executable calls inside template substitutions
and JSX expressions are analyzed.

Supported imports include ES default, namespace and named imports (with aliases)
and unshadowed CommonJS `require` assigned to `const`, including object destructuring.
The API scope includes Node `crypto`/`node:crypto`, `jsonwebtoken`, WebCrypto and
`jose`. The original Node/JSON Web Token rules cover:

- RSA key-pair generation and public encryption/private decryption.
- ECDH and finite-field Diffie-Hellman constructors.
- Explicit MD5/SHA-1 hashes and AES-128 cipher/decipher algorithms.
- Explicit RSA/PSS/ECDSA JWT signing algorithms and verification allowlists.

```typescript
import { createHash as digest } from 'node:crypto';
const algorithm: string = 'md5';
digest(algorithm); // WEAK-HASH at the actual call line
```

Literal algorithms, simple `const` aliases and TypeScript casts are resolved within
lexical scopes. Parameters and local declarations shadow imports. Assignments and
property mutations conservatively invalidate the affected binding throughout the
scope, including calls before the write. Mutable `let`/`var` aliases, dynamic imports,
re-exports, wrappers, indirect object mutation, module resolution and arbitrary
data/control flow are not modeled. Direct alias writes are conservatively invalidated. Calls inside
functions are examined without proving reachability. Imported API names are trusted
as declared. A `createSign` digest name alone does not establish the key type and
therefore does not produce an RSA finding. This bounded analysis can miss risks;
a complete scan is not proof of cryptographic safety.

Syntax errors or unsupported syntax make the scan inconclusive (exit 2, no grade or
new exports), with no regex fallback. JSON coverage separately counts JavaScript
and TypeScript AST files. The parser/grammar versions are pinned for reproducibility
and retain Python 3.9 compatibility; installation on Python versions without a
Tree-sitter wheel requires a C compiler. No Node runtime is required.

The JS/TS analysis version and pinned parser profile participate in the baseline
hash. Baselines from earlier releases are incompatible: review the new inventory
and regenerate explicitly. Structural fingerprints ignore comments, whitespace and
line moves; relevant call/algorithm changes create new identities. SARIF retains
repository-relative paths and actual call locations.


### WebCrypto and jose

WebCrypto detection recognizes unshadowed `crypto`, `globalThis.crypto`,
`window.crypto` and `self.crypto`, plus `webcrypto`/`subtle` imports from Node crypto.
Simple `const` aliases and destructuring are supported. Browser globals are assumed
to refer to their standard APIs unless shadowed or explicitly reassigned; this does
not prove that the runtime exposes those globals.

Algorithm arguments are interpreted by operation, following the
[WebCrypto API](https://nodejs.org/api/webcrypto.html):

- SHA-1 digests and consumed SHA-1 hash parameters in RSA/HMAC key setup,
  ECDSA signatures and PBKDF2/HKDF derivation.
- RSA key generation, RSA encryption/decryption/wrapping, and RSA/ECDSA signing
  and verification. Explicit asymmetric key-import algorithms also count.
- ECDH/X25519/X448 key generation/import and derivation.
- AES-128 only when generation or derivation specifies a 128-bit key length.
  AES-CTR encryption's counter length and AES import parameters do not establish
  a key size. Algorithm names in unrelated argument positions are ignored.

For [`jose`](https://github.com/panva/jose), named/namespace imports and recognized
package subpaths resolve supported key generation/import calls, explicit signature
verification allowlists and encryption/decryption allowlists. CommonJS bindings
are recognized when the target runtime permits loading `jose` that way. Default
imports are not assumed because `jose` has no default export.

Supported fluent builders are `SignJWT`, `CompactSign`, `FlattenedSign`,
`EncryptJWT`, `CompactEncrypt`, `FlattenedEncrypt`, `GeneralSign` and
`GeneralEncrypt`. Detection requires a literal
header configuration followed by the appropriate `sign` or `encrypt`
terminal call. Common JWT claim setters may appear in between. A configured builder
may be assigned to a `const` and used later. Header-only setup, payload strings,
comments and decoding helpers do not generate findings.

```typescript
import { SignJWT } from 'jose';
const alg = 'RS256';
await new SignJWT({ subject: 'example' })
  .setProtectedHeader({ alg })
  .setIssuedAt()
  .sign(privateKey); // RSA-SIGN is located on this terminal call.

await crypto.subtle.digest('SHA-1', data); // WEAK-HASH
```

RSA/PSS, ECDSA, RSA key transport, ECDH-ES and explicit AES-128 JOSE algorithms map
to the existing rules. Allowlists establish configured support, not proof of which
algorithm a token used. Key material, argument validity and runtime/library-version
support are not fully validated. EdDSA and other algorithms without an existing rule
are outside this extension's detection policy.

Staged builders can be created in a `const`, configured in separate statements,
and used through direct `const` aliases. Aliases refer to the same tracked object;
plain lexical blocks preserve updates. Configuration is evaluated in source order,
and earlier calls are not retroactively assigned a later header.

`FlattenedSign` supports `setProtectedHeader` and `setUnprotectedHeader`.
`FlattenedEncrypt` also supports `setSharedUnprotectedHeader`, with
`setUnprotectedHeader` representing the per-recipient header. Compact and JWT
builders accept protected headers only. This follows the
[jose flattened signing API](https://github.com/panva/jose/blob/main/src/jws/flattened/sign.ts)
and [flattened encryption API](https://github.com/panva/jose/blob/main/src/jwe/flattened/encrypt.ts).

```typescript
import { FlattenedSign } from 'jose';
const signer = new FlattenedSign(payload);
const alias = signer;
signer.setProtectedHeader({ typ: 'JWT' });
alias.setUnprotectedHeader({ alg: 'RS256' });
await signer.sign(privateKey); // RSA-SIGN at the terminal call.
```

Header buckets must have disjoint property names, including non-algorithm fields;
even equal duplicate values invalidate inference. Repeated setters, spreads,
computed keys, unknown headers and unsupported methods leave the builder unresolved.
Encryption requires explicit `alg` and `enc` strings. These checks prevent some
invalid configurations from producing findings, but do not validate every JOSE
header constraint or key value. No new rule classifies an unprotected header alone
as a vulnerability: the existing rules describe the resolved cryptographic use.

Branches, loops, short-circuit expressions, try/catch and nested functions do not
propagate captured builder state. References to an existing builder in these
contexts conservatively invalidate it; fully local builders can still be analyzed.
Escapes through call arguments, object/array containers and assignments also suppress
inference. Header objects passed to unresolved functions become unknown. Mutable
`let`/`var` builders, computed method access, interprocedural execution, arbitrary
indirect mutations remain outside the model.
Conservative invalidation can miss real risks, including calls before a later write.

Fingerprints include the resolved algorithm and its protected/unprotected header
bucket, while SARIF points to the terminal call. Moving an algorithm between header
buckets is therefore a baseline change even when the terminal statement is unchanged.

The v8 JS/TS policy changes the baseline profile. Review and regenerate older
baselines explicitly; existing findings remain visible in baseline comparisons and
SARIF. No additional runtime dependencies are needed for this extension.


### General JWS signatures and JWE recipients

`GeneralSign` and `GeneralEncrypt` support multiple entries, including fluent chains,
staged configuration, direct `const` aliases, and their documented package subpaths.
No `jose` or Node runtime is installed or executed to inspect source.

- `GeneralSign.addSignature(key)` returns a signature handle with its own protected
  and unprotected headers. Headers are not set on the parent signer.
- `GeneralEncrypt` owns protected and shared unprotected headers. Each
  `addRecipient(key)` returns a recipient handle with a per-recipient unprotected
  header. Recipient handles cannot set the parent's protected/shared headers.
- Handles can add another entry, call `done()` to return the parent, or invoke the
  parent's zero-argument `sign()`/`encrypt()`. Configuration alone creates no finding.
- `GeneralEncrypt.setAdditionalAuthenticatedData(data)` preserves the tracked
  algorithms; the bytes are not interpreted. Entry keys are not validated.

```typescript
import { GeneralSign, GeneralEncrypt } from 'jose';
const signer = new GeneralSign(payload);
const first = signer.addSignature(rsaPrivateKey);
const second = signer.addSignature(ecPrivateKey);
first.setProtectedHeader({ alg: 'RS256' });
second.setUnprotectedHeader({ alg: 'ES256' });
await signer.sign(); // RSA-SIGN and ECDSA-SIGN at this terminal call.

await new GeneralEncrypt(payload)
  .setProtectedHeader({ enc: 'A128GCM' })
  .addRecipient(rsaPublicKey).setUnprotectedHeader({ alg: 'RSA-OAEP-256' })
  .addRecipient(ecPublicKey).setUnprotectedHeader({ alg: 'ECDH-ES+A256KW' })
  .encrypt(); // RSA-ENCRYPT, ECDH and AES-128.
```

The scanner checks the entire operation before emitting findings: at least one
entry must exist, every entry must have resolved supported algorithm strings, and
header buckets must be disjoint within each entry. Identical field names on separate
signatures/recipients are allowed. All recipients must agree on `enc`; `dir` and
unwrapped `ECDH-ES` are allowed only for a single recipient. All signatures must
agree on protected `b64` (default `true`); explicit `false` requires `crit: ['b64']`.
An unresolved, escaped or invalid entry suppresses inference for its whole operation,
including sibling entries. The existing conservative control-flow handling applies
to parent builders and entry handles alike. Already emitted terminal findings are
not changed by later additions.

These checks follow the official
[GeneralSign API](https://github.com/panva/jose/blob/main/src/jws/general/sign.ts)
and [GeneralEncrypt API](https://github.com/panva/jose/blob/main/src/jwe/general/encrypt.ts).
Support is bounded: options and key-management inputs must satisfy the static
checks below; unknown algorithms and unsupported methods remain unresolved. The scanner does not fully validate keys,
header constraints, argument types or runtime/library-version support. Supported
algorithms without an existing risk rule do not create findings; this is not a
claim that they are quantum-safe.

Reporting retains one finding per rule/source line. Evidence includes every affected
entry's ordinal, algorithm and header bucket, so repeated algorithms in multiple
entries remain represented in fingerprints. Adding/removing/reordering affected
entries can change the aggregate identity. Comment/formatting changes and line moves
preserve it. SARIF points to the actual terminal call, and baseline comparisons keep
existing risks visible alongside newly detected ones.


### Key-management parameters and critical extensions

`setKeyManagementParameters` is supported on `CompactEncrypt`, `FlattenedEncrypt`,
`EncryptJWT` and individual `GeneralEncrypt` recipient handles. It is not a parent
`GeneralEncrypt` method or a signing method. Parameters are separate from JOSE
headers: `alg`, `enc` and `crit` inside a parameter object never select an algorithm.
Repeated setters, unknown objects, spreads and unsupported fields suppress inference.

The bounded parameter checks follow the
[jose key-management implementation](https://github.com/panva/jose/blob/main/src/lib/key_management.ts):

- ECDH-ES variants accept raw `apu`/`apv` bytes; explicitly supplied values must be
  distinct. Mixing header party-info with raw parameters remains unresolved.
- PBES2 accepts a positive safe-integer `p2c` and an optional `p2s` of at least 8 bytes.
- AES-GCM key wrapping accepts a 12-byte `iv`.
- Empty parameters are accepted for other supported encryption algorithms. Fields
  belonging to another family, opaque `epk` inputs and collisions with generated
  header fields remain unresolved. Conservative collision checks may reject setups
  that a particular library version could overwrite successfully.

Static bytes are recognized from unshadowed `new Uint8Array()`, a literal integer
length, a literal byte array, or `new TextEncoder().encode(literalString)`. Simple
`const` aliases of byte values and constructors work. Values are limited to 4096 bytes; sparse arrays, dynamic data,
constructor overrides and surrogate escape sequences remain unresolved. These are
syntax-only models: no constructors, randomness or inspected code execute. Explicit
salts/IVs in examples are scanner inputs, not recommended cryptographic practice.

```typescript
import { GeneralEncrypt } from 'jose';
const message = new GeneralEncrypt(payload)
  .setProtectedHeader({ enc: 'A256GCM', crit: ['profile'], profile: 'v1' });
const recipient = message.addRecipient(publicKey, { crit: { profile: true } });
recipient.setUnprotectedHeader({ alg: 'ECDH-ES' });
recipient.setKeyManagementParameters({ apu: new TextEncoder().encode('sender') });
await message.encrypt(); // ECDH at the terminal call.
```

For single-entry builders, `crit` options belong to `sign(key, options)` or
`encrypt(key, options)`. General builders take them separately for each
`addSignature(key, options)` or `addRecipient(key, options)`. Builder options are
limited to a literal `{ crit: { extension: boolean } }` (or an empty object),
including resolved `const` objects and direct property reads.

The scanner models the library's
[critical-header checks](https://github.com/panva/jose/blob/main/src/lib/validate.ts):
`crit` must be protected, nonempty, contain unique nonempty names, and refer to
recognized, statically present extension values. An option value of `true` requires
that extension to be protected; `false` allows it in any header bucket, but does not
make it optional. JWS built-in `b64` recognition remains protection-required even
if options specify `false`. Unencoded payloads remain unsupported on compact/JWT
signers. General signatures must still agree on `b64`, and each entry must recognize
its own critical parameters. Unknown extension values, dynamic recognition maps and
invalid sibling entries suppress inference for the operation.

Direct jose verification/decryption functions validate the static shape of `crit`
options alongside explicit algorithm allowlists. The scanner does not decode tokens
or verify whether a runtime token's critical headers are valid. Recognition does
not establish that an application implements an extension's semantics; it does not
create an additional vulnerability finding by itself.

Parameter and option objects (including nested references) participate in escape
checks. Fingerprints include their resolved static configuration; byte evidence is
represented by length and a digest rather than raw byte contents. Older
baselines are incompatible with the current v8 policy and require explicit review and
regeneration. No new runtime dependencies are required.

### Generated key objects and ephemeral ECDH keys

The JS/TS scanner tracks `await jose.generateKeyPair(algorithm, options)` through
`const` bindings, direct property reads, simple object destructuring (including
renamed bindings), aliases, and literal object containers. Supported metadata
covers RSA, ECDSA, Ed25519, and ECDH key pairs. It records algorithm, public/private
kind, and curve, without generating keys or executing inspected code.

```typescript
import { generateKeyPair, CompactEncrypt } from 'jose';
const recipient = await generateKeyPair('ECDH-ES', { crv: 'P-256' });
const { privateKey: ephemeral } = await generateKeyPair('ECDH-ES', { crv: 'P-256' });
await new CompactEncrypt(payload)
  .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM' })
  .setKeyManagementParameters({ epk: ephemeral })
  .encrypt(recipient.publicKey);
```

The [JOSE key-management implementation](https://github.com/panva/jose/blob/main/src/lib/key_management.ts)
accepts a private ECDH key as the `epk` input; its generated header contains the
public JWK. The scanner accepts this input only with resolved private ECDH
provenance and checks curve agreement when the recipient key is also resolved.
Public keys, raw/example JWKs, incompatible keys, unresolved `epk` inputs, and
collisions with an existing `epk` header suppress operation inference. This also
applies to each GeneralEncrypt recipient; an incompatible entry suppresses the
whole operation. Known generated keys are checked against signing/encryption
headers, but never supply a missing `alg`.

This is bounded source analysis, not runtime key validation. Imports outside the supported literal formats described below,
Node KeyObjects, WebCrypto-produced keys, unawaited promises, callbacks, dynamic
properties, and interprocedural key flows are not resolved as key provenance.
External keys still permit the existing explicit-header detection when no `epk`
provenance is required. Unknown calls invalidate reachable tracked objects.
Generation calls retain their independent findings even when a later operation
is unresolved. Runtime support and successful cryptographic execution are not
established by these findings.

Key metadata participates in stable fingerprints. This v8 analysis policy requires
review and regeneration of older baselines. No new runtime dependencies are added.


### Verifying a GitHub-installed distribution

After running `scripts/validate.py`, verify the actual GitHub installation outside
its checkout with `scripts/verify_installed.py`. Install the chosen GitHub ref into
a fresh virtual environment, add `pytest>=8,<9` and `jsonschema>=4,<5`, and copy the
matching commit's `tests/` directory (including schemas and fixtures) outside the
repository. Then run:

```bash
python scripts/verify_installed.py --python /path/to/venv/bin/python \
  --tests /path/to/copied/tests --openssl /path/to/openssl \
  --expected-commit FULL_COMMIT_SHA --output installed-report.json
```

The command verifies installed Git provenance, runs the entire suite against
site-packages, and exercises the console entry point, baseline policies and exports.
It requires nonempty tests without skips; exits are 0 for passing checks, 1 for
failed checks, and 2 for invalid inputs or runner errors. Keep separate reports for
each Python/TLS environment. The source/package runner remains the primary release
validation command. TLS regressions include authenticated local servers while
Python's TLS context is deliberately unavailable.


### Imported JOSE keys

Awaited `importJWK`, `importPKCS8`, and `importSPKI` calls now propagate key metadata
through the same supported const aliases, object containers and destructuring.
Main-module and `jose/key/import` named/namespace imports are recognized. No source
code is executed and no key files are read from paths mentioned in inspected code.

- JWK: literal RSA, EC (P-256/P-384/P-521), and OKP (X25519/Ed25519) public/private
  material is parsed and checked for the supported algorithm. EC/OKP private and
  public components must agree; RSA private imports require complete CRT fields.
  Multiprime RSA is unresolved. RSA inference is bounded to 2048–8192 bits.
- PKCS8/SPKI: literal, unencrypted, canonical PEM key material is parsed locally
  using the existing cryptography dependency. Labels, encoding, key kind, curve
  and algorithm must agree. PEM input is bounded to 16 KiB. Certificate handling is described below;
  traditional PKCS1/SEC1 PEM, encrypted keys and noncanonical encodings are outside
  this provenance analysis.
- `importJWK` uses an explicit algorithm argument or falls back to `jwk.alg` when
  the argument is omitted. Supported asymmetric imports validate `key_ops` and
  `ext`; literal `extractable` options may override `ext`. Operation usage is
  checked separately, including `deriveBits` for an ephemeral private key.
- `oct` JWK imports return raw symmetric bytes, not asymmetric CryptoKeys. The
  scanner tracks only their length (at most 4096 decoded bytes), checks compatible
  symmetric operations, and never treats them as `epk`. Their `alg` metadata does
  not select an asymmetric algorithm. As in jose's import adapter, asymmetric
  `use` metadata does not override the selected CryptoKey algorithm.

Malformed, unsupported or unresolved recognized imports do not become trusted
key provenance. Unawaited imports remain promises. Fully literal invalid imports
also suppress import-algorithm findings; dynamic material can retain existing
explicit algorithm hints, which are not proof of a successful import. Unrelated
external key values retain the prior explicit-header analysis. Missing headers
are never filled from key metadata. Unknown calls and mutations retain the bounded
escape/invalidation behavior; interprocedural imports remain outside scope.

Imported private ECDH keys can supply `epk`, with recipient curve checks and
whole-operation validation for general builders. Public keys cannot sign or act
as ephemeral private keys. Static validation does not establish runtime algorithm
availability or successful encryption/signing.

Import source snippets are conservatively redacted. Private-key literals sharing
a line with another observation are also redacted. JS/TS evidence uses source
structure digests rather than retaining raw key strings, and propagated evidence
contains only algorithm, kind, curve, usages and symmetric bit length. The v8
profile requires review and regeneration of older baselines.


### X.509 certificate key imports

Awaited `jose.importX509(certificate, algorithm, options)` now participates in the
same key provenance tracking, including aliases and the `jose/key/import` subpath.
The scanner accepts one literal PEM `CERTIFICATE` up to 16 KiB, parses its X.509
structure, and extracts the original subject SPKI. It then applies the existing
public-key algorithm/curve/size checks. RSA, P-256/P-384/P-521, Ed25519 and X25519
subject keys are supported within the existing bounds. Restricted RSA-PSS subject
key OIDs remain unresolved instead of being normalized to ordinary RSA.

Certificate-derived keys are always public: they can be compatible encryption
recipients but cannot sign or supply a private `epk`. General builders still reject
an operation with an incompatible recipient. Literal malformed certificates,
wrong PEM labels, concatenated certificates, trailing content, unknown options,
and unsupported algorithm/key combinations remain unresolved. Unawaited calls are
promises. Dynamic imports can retain explicit algorithm hints without establishing
key provenance; comments and examples do not create import calls.

Like [jose's certificate import adapter](https://github.com/panva/jose/blob/main/src/lib/asn1.ts),
this analysis extracts keys; it does not authenticate certificates. Issuer signature
algorithms, certificate expiry, trust chains, hostname matching, revocation and
certificate usage extensions do not establish or override the imported key's
algorithm. Parsing an expired or self-signed certificate therefore can still yield
key metadata. This behavior is separate from the authenticated TLS website scanner.
No certificate file paths are opened and no trust/network lookups are performed.

Import snippets retain conservative redaction and source-digest evidence. This v8
analysis profile requires review and regeneration of older baselines. No new
runtime dependencies are added.
