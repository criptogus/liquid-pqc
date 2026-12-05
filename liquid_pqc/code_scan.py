"""Source code scanner: finds quantum-vulnerable cryptography (RSA, ECC, DH) in a project."""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from bisect import bisect_right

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


@dataclass
class CodeScanResult:
    findings: list[CodeFinding] = field(default_factory=list)
    status: str = "complete"
    files_seen: int = 0
    files_eligible: int = 0
    files_scanned: int = 0
    files_skipped: int = 0
    directories_skipped: int = 0
    errors: list[str] = field(default_factory=list)


def scan_code(root: str) -> CodeScanResult:
    """Report coverage within supported file types; never rate an empty/partial scan."""
    result = CodeScanResult()
    if not os.path.isdir(root):
        result.status = "error"
        result.errors.append("O caminho deve ser uma pasta existente.")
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
            eligible = (name == ".env" or name.startswith(".env.") or
                        os.path.splitext(name)[1].lower() in EXTENSIONS | {".pem", ".key"})
            if not eligible:
                result.files_skipped += 1
                continue
            result.files_eligible += 1
            try:
                if os.path.islink(path):
                    raise OSError("link simbólico não examinado")
                if not stat.S_ISREG(os.stat(path).st_mode):
                    raise OSError("arquivo não regular não examinado")
                with open(path, "rb") as fh:
                    raw = fh.read(MAX_FILE_BYTES + 1)
                if len(raw) > MAX_FILE_BYTES:
                    raise ValueError("arquivo excede o limite de tamanho")
                content = raw.decode("utf-8")
            except (OSError, ValueError) as exc:
                result.files_skipped += 1
                result.errors.append(f"{os.path.relpath(path, root)}: {exc}")
                continue
            result.files_scanned += 1
            rel = os.path.relpath(path, root)
            lines = content.splitlines()
            starts = [0] + [m.end() for m in re.finditer("\n", content)]
            for rule in RULES:
                seen_lines = set()
                for match in rule.pattern.finditer(content):
                    number = bisect_right(starts, match.start())
                    if number in seen_lines:
                        continue
                    seen_lines.add(number)
                    snippet = "[chave privada omitida]" if rule.id == "PEM-RSA-KEY" else lines[number - 1].strip()[:160]
                    result.findings.append(CodeFinding(rule.id, rule.severity, rule.title, rule.fix,
                                                       rel, number, snippet))
    if result.errors or not result.files_scanned:
        result.status = "inconclusive"
        if not result.files_scanned:
            result.errors.append("Nenhum arquivo elegível foi examinado.")
    return result


def scan_path(root: str) -> list[CodeFinding]:
    """Compatibility API. Use scan_code for coverage and execution status."""
    return scan_code(root).findings
