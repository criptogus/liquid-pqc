"""Source code scanner: finds quantum-vulnerable cryptography (RSA, ECC, DH) in a project."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__", ".next", "vendor", "target"}
EXTENSIONS = {".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rb", ".php", ".cs",
              ".conf", ".yaml", ".yml", ".toml", ".json", ".env", ".sh", ".tf"}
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


def scan_path(root: str) -> list[CodeFinding]:
    findings: list[CodeFinding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if os.path.splitext(name)[1].lower() not in EXTENSIONS and not name.endswith((".pem", ".key")):
                continue
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    lines = fh.readlines()
            except OSError:
                continue
            rel = os.path.relpath(path, root)
            for number, text in enumerate(lines, 1):
                for rule in RULES:
                    if rule.pattern.search(text):
                        findings.append(CodeFinding(rule.id, rule.severity, rule.title, rule.fix,
                                                    rel, number, text.strip()[:160]))
    return findings
