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
       "Geração de chave RSA (quebrável por computador quântico)",
       "Para troca de chaves use ML-KEM (liboqs, OpenSSL 3.5+); para assinatura, ML-DSA. Em transição, use modo híbrido."),
    _r("RSA-ENCRYPT", "high",
       r"PKCS1_OAEP|padding\.OAEP|publicEncrypt\s*\(|RSA/ECB/|RSA_PKCS1|rsa\.EncryptOAEP|rsa\.EncryptPKCS1",
       "Criptografia RSA de dados ou chaves",
       "Troque o encapsulamento RSA por ML-KEM-768 (híbrido com X25519) e AES-256-GCM para os dados."),
    _r("ECDH", "high",
       r"\bECDH\b|createECDH\s*\(|ec\.ECDH\s*\(|X25519PrivateKey|ecdh\.P256|KeyAgreement\.getInstance\s*\(\s*\"(EC)?DH\"|diffie[-_]?hellman|createDiffieHellman",
       "Troca de chaves Diffie-Hellman / ECDH clássica",
       "Use troca híbrida X25519 + ML-KEM-768 (ex.: X25519MLKEM768 no TLS; liboqs ou Bouncy Castle no app)."),
    _r("ECDSA-SIGN", "medium",
       r"\bECDSA\b|ec\.SECP256R1|ec\.SECP384R1|ecdsa\.Sign|SHA256withECDSA|['\"]ES256['\"]|['\"]ES384['\"]|secp256k1",
       "Assinatura ECDSA (quebrável por computador quântico)",
       "Planeje migrar para ML-DSA (FIPS 204). Assinaturas de longa duração (contratos, firmware) são prioridade."),
    _r("RSA-SIGN", "medium",
       r"['\"]RS256['\"]|['\"]RS512['\"]|['\"]PS256['\"]|SHA256withRSA|PKCS1v15\s*\(|createSign\s*\(",
       "Assinatura RSA (ex.: JWT RS256)",
       "Planeje migrar para ML-DSA; enquanto isso, prefira tokens de vida curta."),
    _r("WEAK-HASH", "low",
       r"\b(md5|sha1)\s*\(|createHash\s*\(\s*['\"](md5|sha1)['\"]|hashlib\.(md5|sha1)\b|MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-?1)\"",
       "Hash fraco (MD5/SHA-1)",
       "Use SHA-256 ou superior; o algoritmo de Grover reduz a margem de hashes curtos."),
    _r("AES-128", "low",
       r"aes-128|AES128|algorithms\.AES128|['\"]A128GCM['\"]",
       "AES-128 (margem reduzida contra Grover)",
       "Prefira AES-256 para dados de longa vida."),
    _r("PEM-RSA-KEY", "high",
       r"-----BEGIN RSA PRIVATE KEY-----|-----BEGIN EC PRIVATE KEY-----",
       "Chave privada clássica gravada no repositório",
       "Remova a chave do código, gire-a imediatamente e guarde em um cofre de segredos."),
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
