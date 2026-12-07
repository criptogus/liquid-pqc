"""Source code scanner: finds quantum-vulnerable cryptography (RSA, ECC, DH) in a project."""
from __future__ import annotations

import os
import hashlib
import io
import tokenize
import json
from pathlib import Path
import re
import stat
from dataclasses import dataclass, field
from bisect import bisect_right

from .python_scan import analyze_python
from .javascript_scan import analyze_javascript, JAVASCRIPT_EXTENSIONS

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__", ".next", "vendor", "target"}
EXTENSIONS = {".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rb", ".php", ".cs",
              ".conf", ".yaml", ".yml", ".toml", ".json", ".env", ".sh", ".tf"}
EXTENSIONS |= JAVASCRIPT_EXTENSIONS
MAX_FILE_BYTES = 1_000_000


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    pattern: re.Pattern
    title: str
    fix: str


def _r(id_, sev, regex, title, fix):
    return Rule(id_, sev, re.compile(regex, re.IGNORECASE), title, fix)


RULES = [
    _r("RSA-KEYGEN", "high",
       r"generate_private_key\s*\(\s*public_exponent|rsa\.GenerateKey|generateKeyPair(Sync)?\s*\(\s*['\"]rsa['\"]|KeyPairGenerator\.getInstance\s*\(\s*\"RSA\"|RSA\.generate\s*\(|ssh-keygen\s+-t\s+rsa",
       "RSA key generation (breakable by a quantum computer)",
       "For key exchange use ML-KEM (liboqs, OpenSSL 3.5+); for signatures, ML-DSA. During the transition, use hybrid mode."),
    _r("RSA-ENCRYPT", "high",
       r"PKCS1_OAEP|padding\.OAEP|publicEncrypt\s*\(|RSA/ECB/|RSA_PKCS1|rsa\.EncryptOAEP|rsa\.EncryptPKCS1",
       "RSA encryption of data or keys",
       "Replace RSA key encapsulation with ML-KEM-768 (hybrid with X25519) and use AES-256-GCM for the data."),
    _r("ECDH", "high",
       r"\bECDH\b|createECDH\s*\(|ec\.ECDH\s*\(|X25519PrivateKey|ecdh\.P256|KeyAgreement\.getInstance\s*\(\s*\"(EC)?DH\"|diffie[-_]?hellman|createDiffieHellman",
       "Classical Diffie-Hellman / ECDH key exchange",
       "Use hybrid X25519 + ML-KEM-768 key exchange (e.g. X25519MLKEM768 in TLS; liboqs or Bouncy Castle in the app)."),
    _r("ECDSA-SIGN", "medium",
       r"\bECDSA\b|ec\.SECP256R1|ec\.SECP384R1|ecdsa\.Sign|SHA256withECDSA|['\"]ES256['\"]|['\"]ES384['\"]|secp256k1",
       "ECDSA signature (breakable by a quantum computer)",
       "Plan a migration to ML-DSA (FIPS 204). Long-lived signatures (contracts, firmware) are the priority."),
    _r("RSA-SIGN", "medium",
       r"['\"]RS256['\"]|['\"]RS512['\"]|['\"]PS256['\"]|SHA256withRSA|PKCS1v15\s*\(|createSign\s*\(",
       "RSA signature (e.g. JWT RS256)",
       "Plan a migration to ML-DSA; meanwhile, prefer short-lived tokens."),
    _r("WEAK-HASH", "low",
       r"\b(md5|sha1)\s*\(|createHash\s*\(\s*['\"](md5|sha1)['\"]|hashlib\.(md5|sha1)\b|MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-?1)\"",
       "Weak hash (MD5/SHA-1)",
       "Use SHA-256 or stronger; Grover's algorithm reduces the security margin of short hashes."),
    _r("AES-128", "low",
       r"aes-128|AES128|algorithms\.AES128|['\"]A128GCM['\"]",
       "AES-128 (reduced margin against Grover)",
       "Prefer AES-256 for long-lived data."),
    _r("PEM-RSA-KEY", "high",
       r"-----BEGIN RSA PRIVATE KEY-----|-----BEGIN EC PRIVATE KEY-----",
       "Classical private key committed to the repository",
       "Remove the key from the code, rotate it immediately and store it in a secrets vault."),
]


@dataclass
class CodeFinding:
    rule_id: str
    severity: str
    title: str
    fix: str
    file: str
    line: int
    snippet: str
    fingerprint: str = ""


@dataclass
class CodeScanResult:
    findings: list[CodeFinding] = field(default_factory=list)
    status: str = "complete"
    files_seen: int = 0
    files_eligible: int = 0
    files_scanned: int = 0
    python_files_scanned: int = 0
    javascript_files_scanned: int = 0
    typescript_files_scanned: int = 0
    text_files_scanned: int = 0
    files_skipped: int = 0
    directories_skipped: int = 0
    errors: list[str] = field(default_factory=list)


def scan_code(root: str, *, exclude_files=()) -> CodeScanResult:
    """Report coverage within supported file types; never rate an empty/partial scan."""
    result = CodeScanResult()
    excluded = {Path(path).resolve() for path in exclude_files if path}
    if not os.path.isdir(root):
        result.status = "error"
        result.errors.append("The path must be an existing directory.")
        return result

    def walk_error(exc):
        result.errors.append(f"{exc.filename}: {exc.strerror}")

    for dirpath, dirnames, filenames in os.walk(root, onerror=walk_error):
        kept = [d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))]
        result.directories_skipped += len(dirnames) - len(kept)
        dirnames[:] = sorted(kept)
        for name in sorted(filenames):
            result.files_seen += 1
            path = os.path.join(dirpath, name)
            if not os.path.islink(path) and Path(path).resolve() in excluded:
                result.files_skipped += 1
                continue
            eligible = (name == ".env" or name.startswith(".env.") or
                        os.path.splitext(name)[1].lower() in EXTENSIONS | {".pem", ".key"})
            if not eligible:
                result.files_skipped += 1
                continue
            result.files_eligible += 1
            try:
                if os.path.islink(path):
                    raise OSError("symbolic link not scanned")
                if not stat.S_ISREG(os.stat(path).st_mode):
                    raise OSError("non-regular file not scanned")
                with open(path, "rb") as fh:
                    raw = fh.read(MAX_FILE_BYTES + 1)
                if len(raw) > MAX_FILE_BYTES:
                    raise ValueError("file exceeds size limit")
                if name.lower().endswith(".py"):
                    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
                    content = raw.decode(encoding)
                else:
                    content = raw.decode("utf-8")
            except (OSError, ValueError, SyntaxError, LookupError) as exc:
                result.files_skipped += 1
                result.errors.append(f"{os.path.relpath(path, root)}: {exc}")
                continue
            rel = Path(os.path.relpath(path, root)).as_posix()
            lines = content.splitlines()
            extension = Path(name).suffix.lower()
            if extension == ".py" or extension in JAVASCRIPT_EXTENSIONS:
                language = "Python" if extension == ".py" else "JavaScript/TypeScript"
                try:
                    observations = analyze_python(content) if extension == ".py" else analyze_javascript(content, extension)
                except (SyntaxError, ValueError, RecursionError) as exc:
                    result.files_skipped += 1
                    line = getattr(exc, "lineno", None)
                    result.errors.append(f"{rel}:{line or '?'}: {language} AST analysis failed ({type(exc).__name__}); "
                                         "fix the syntax or use a parser/runtime supporting this file")
                    continue
                result.files_scanned += 1
                if extension == ".py":
                    result.python_files_scanned += 1
                elif extension in {".ts", ".tsx", ".mts", ".cts"}:
                    result.typescript_files_scanned += 1
                else:
                    result.javascript_files_scanned += 1
                rules = {rule.id: rule for rule in RULES}
                for observation in observations:
                    rule = rules[observation.rule_id]
                    snippet = ("[private key redacted]" if rule.id == "PEM-RSA-KEY" or observation.redacted else
                               lines[observation.line - 1].strip()[:160])
                    identity = [rule.id, rule.severity, rel, observation.evidence]
                    fingerprint = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()
                    result.findings.append(CodeFinding(rule.id, rule.severity, rule.title, rule.fix,
                                                       rel, observation.line, snippet, fingerprint))
                continue
            result.files_scanned += 1
            result.text_files_scanned += 1
            starts = [0] + [m.end() for m in re.finditer("\n", content)]
            for rule in RULES:
                seen_lines = set()
                for match in rule.pattern.finditer(content):
                    number = bisect_right(starts, match.start())
                    if number in seen_lines:
                        continue
                    seen_lines.add(number)
                    snippet = "[private key redacted]" if rule.id == "PEM-RSA-KEY" else lines[number - 1].strip()[:160]
                    identity = [rule.id, rule.severity, rel, lines[number - 1].strip(),
                                "\n".join(line.strip() for line in match.group().splitlines())]
                    fingerprint = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()
                    result.findings.append(CodeFinding(rule.id, rule.severity, rule.title, rule.fix,
                                                       rel, number, snippet, fingerprint))
    if result.errors or not result.files_scanned:
        result.status = "inconclusive"
        if not result.files_scanned:
            result.errors.append("No eligible files were scanned.")
    return result


def scan_path(root: str) -> list[CodeFinding]:
    """Compatibility API. Use scan_code for coverage and execution status."""
    return scan_code(root).findings
