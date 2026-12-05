"""Authenticated TLS probes delegated to OpenSSL; no handcrafted key material."""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import subprocess
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768"}


@dataclass
class ProbeResult:
    group: str
    status: str  # supported, rejected, inconclusive
    detail: str


@dataclass
class TlsResult:
    host: str
    reachable: bool = False
    tls_version: str | None = None
    cert_algorithm: str | None = None
    cert_key_bits: int | None = None
    cert_issuer: str | None = None
    pq_hybrid_group: str | None = None
    error: str | None = None
    findings: list[dict] = field(default_factory=list)
    status: str = "inconclusive"
    probes: list[ProbeResult] = field(default_factory=list)


def probe_pq_group(host: str, group: int, port: int = 443, timeout: float = 8.0,
                   openssl: str = "openssl", cafile: str | None = None) -> ProbeResult:
    name = PQ_GROUPS[group]
    endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    try:
        ipaddress.ip_address(host)
        verify = ["-verify_ip", host]
    except ValueError:
        verify = ["-verify_hostname", host]
    command = [openssl, "s_client", "-connect", endpoint, "-servername", host,
               "-tls1_3", "-groups", name, "-verify_return_error", *verify,
               "-brief", "-no_ign_eof"]
    if cafile:
        command += ["-CAfile", cafile]
    try:
        proc = subprocess.run(command, input="", capture_output=True, text=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ProbeResult(name, "inconclusive", f"{type(exc).__name__}: backend indisponível ou timeout")
    output = proc.stdout + "\n" + proc.stderr
    # -brief prints only after the handshake. Require trust, protocol and selected group.
    negotiated = re.search(r"(?:Negotiated TLS1[.]3 group|Server Temp Key):\s*" +
                           re.escape(name) + r"(?:\s|,|$)", output)
    if (proc.returncode == 0 and "CONNECTION ESTABLISHED" in output and
            "Protocol version: TLSv1.3" in output and "Verification: OK" in output and negotiated):
        return ProbeResult(name, "supported", "Handshake TLS 1.3 autenticado concluído")
    # A peer alert is evidence of rejection, not proof the server cannot support PQC.
    if re.search(r"(?:(?:sslv3|ssl/tls) alert handshake failure|(?:tlsv1|ssl/tls) alert protocol version)", output):
        return ProbeResult(name, "rejected", "Servidor rejeitou a tentativa com este grupo")
    return ProbeResult(name, "inconclusive", "Handshake não confirmado; verifique backend, rede e confiança do certificado")


def _cert_info(cert: x509.Certificate) -> tuple[str, int | None]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECDSA ({key.curve.name})", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    return type(key).__name__, None


def scan_host(target: str, port: int = 443, timeout: float = 8.0,
              openssl: str = "openssl", cafile: str | None = None) -> TlsResult:
    result = TlsResult(host=target)
    try:
        parsed = urlsplit(target if "://" in target else "//" + target)
        if parsed.scheme and parsed.scheme not in ("http", "https"):
            raise ValueError("esquema não suportado")
        if not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("domínio inválido")
        host = parsed.hostname.encode("idna").decode("ascii")
        if any(c.isspace() for c in host):
            raise ValueError("domínio inválido")
        port = parsed.port or port
        result.host = host
        ctx = ssl.create_default_context(cafile=cafile)
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                result.reachable = True
                result.tls_version = tls.version()
                der = tls.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
        result.cert_algorithm, result.cert_key_bits = _cert_info(cert)
        result.cert_issuer = cert.issuer.rfc4514_string()
    except (OSError, ValueError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"
        return result

    for code, name in PQ_GROUPS.items():
        probe = probe_pq_group(host, code, port, timeout, openssl, cafile)
        result.probes.append(probe)
        if probe.status == "supported":
            result.pq_hybrid_group = name
            result.status = "complete"
            break
    else:
        if all(p.status == "rejected" for p in result.probes):
            result.status = "complete"
        else:
            result.error = "Sondagem PQ inconclusiva: " + "; ".join(p.group + ": " + p.detail for p in result.probes)
    _build_findings(result)
    return result


def _build_findings(r: TlsResult) -> None:
    if r.pq_hybrid_group:
        r.findings.append({
            "id": "TLS-PQ-OK", "severity": "info",
            "title": f"Troca de chaves pós-quântica híbrida ativa ({r.pq_hybrid_group})",
            "fix": "Nada a fazer. Mantenha o servidor e a CDN atualizados.",
        })
    elif r.status == "complete":
        r.findings.append({
            "id": "TLS-PQ-MISSING", "severity": "high",
            "title": "Servidor rejeitou as tentativas de troca pós-quântica (ML-KEM híbrido)",
            "fix": "Ative X25519MLKEM768: OpenSSL 3.5+, nginx/Caddy recentes ou CDN com PQC (Cloudflare já oferece). "
                   "Isso protege o tráfego contra 'colete agora, decifre depois'.",
        })
    if r.tls_version and r.tls_version != "TLSv1.3":
        r.findings.append({
            "id": "TLS-VERSION", "severity": "medium",
            "title": f"Conexão negociada em {r.tls_version}",
            "fix": "Habilite TLS 1.3; a troca de chaves pós-quântica só existe em TLS 1.3.",
        })
    alg = r.cert_algorithm or ""
    if alg.startswith("RSA") and (r.cert_key_bits or 0) < 2048:
        r.findings.append({
            "id": "CERT-RSA-WEAK", "severity": "high",
            "title": f"Certificado RSA com chave curta ({r.cert_key_bits} bits)",
            "fix": "Reemita o certificado com ECDSA P-256 ou RSA 3072+.",
        })
    r.findings.append({
        "id": "CERT-CLASSICAL", "severity": "low",
        "title": f"Chave pública do certificado: {alg}",
        "fix": "Esperado hoje: certificados ML-DSA ainda não são aceitos pelos navegadores. "
               "Planeje a troca quando as autoridades certificadoras oferecerem.",
    })
