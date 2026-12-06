"""Authenticated TLS probes delegated to OpenSSL; no handcrafted key material."""
from __future__ import annotations

import ipaddress
import re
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


def _client_command(host, port, openssl, cafile):
    """Use the same trust and peer-identity policy for every handshake."""
    endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    try:
        ipaddress.ip_address(host)
        verify = ["-verify_ip", host]
    except ValueError:
        verify = ["-verify_hostname", host]
    command = [openssl, "s_client", "-connect", endpoint, "-servername", host,
               "-verify_return_error", *verify, "-no_ign_eof"]
    if cafile:
        command += ["-CAfile", cafile]
    return command


def _peer_certificate(host, port, timeout, openssl, cafile):
    # Do not use Python's ssl module: Apple Python can be linked to LibreSSL
    # without TLS 1.3 even when the selected external backend supports it.
    command = _client_command(host, port, openssl, cafile) + ["-showcerts"]
    proc = subprocess.run(command, input="", capture_output=True, text=True,
                          timeout=timeout, check=False)
    output = proc.stdout
    protocol = re.search(r"^New, (TLSv1(?:\.[0-3])?), Cipher is (?!\(NONE\))\S+", output, re.MULTILINE)
    verified = re.search(r"^\s*Verify return code: 0 \(ok\)\s*$", output, re.MULTILINE)
    pem = re.search(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----", output)
    if proc.returncode != 0 or not protocol or not verified or not pem:
        raise ValueError("Authenticated certificate handshake not confirmed; check backend, network and certificate trust")
    return protocol.group(1), x509.load_pem_x509_certificate(pem.group().encode('ascii'))


def probe_pq_group(host: str, group: int, port: int = 443, timeout: float = 8.0,
                   openssl: str = "openssl", cafile: str | None = None) -> ProbeResult:
    name = PQ_GROUPS[group]
    command = _client_command(host, port, openssl, cafile) + ["-tls1_3", "-groups", name, "-brief"]
    try:
        proc = subprocess.run(command, input="", capture_output=True, text=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ProbeResult(name, "inconclusive", f"{type(exc).__name__}: backend unavailable or timed out")
    output = proc.stdout + "\n" + proc.stderr
    # -brief prints only after the handshake. Require trust, protocol and selected group.
    negotiated = re.search(r"(?:Negotiated TLS1[.]3 group|Server Temp Key):\s*" +
                           re.escape(name) + r"(?:\s|,|$)", output)
    if (proc.returncode == 0 and "CONNECTION ESTABLISHED" in output and
            "Protocol version: TLSv1.3" in output and "Verification: OK" in output and negotiated):
        return ProbeResult(name, "supported", "Authenticated TLS 1.3 handshake completed")
    # A peer alert is evidence of rejection, not proof the server cannot support PQC.
    if re.search(r"(?:(?:sslv3|ssl/tls) alert handshake failure|(?:tlsv1|ssl/tls) alert protocol version)", output):
        return ProbeResult(name, "rejected", "Server rejected the attempt with this group")
    return ProbeResult(name, "inconclusive", "Handshake not confirmed; check backend, network and certificate trust")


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
            raise ValueError("unsupported URL scheme")
        if not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("invalid host")
        host = parsed.hostname.encode("idna").decode("ascii")
        if any(c.isspace() for c in host):
            raise ValueError("invalid host")
        port = parsed.port or port
        result.host = host
        protocol, cert = _peer_certificate(host, port, timeout, openssl, cafile)
        result.reachable = True
        result.tls_version = protocol
        result.cert_algorithm, result.cert_key_bits = _cert_info(cert)
        result.cert_issuer = cert.issuer.rfc4514_string()
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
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
            result.error = "Inconclusive PQ probe: " + "; ".join(p.group + ": " + p.detail for p in result.probes)
    _build_findings(result)
    return result


def _build_findings(r: TlsResult) -> None:
    if r.pq_hybrid_group:
        r.findings.append({
            "id": "TLS-PQ-OK", "severity": "info",
            "title": f"Hybrid post-quantum key exchange enabled ({r.pq_hybrid_group})",
            "fix": "Nothing to do. Keep your server and CDN up to date.",
        })
    elif r.status == "complete":
        r.findings.append({
            "id": "TLS-PQ-MISSING", "severity": "high",
            "title": "Server rejected the post-quantum key exchange attempts (hybrid ML-KEM)",
            "fix": "Enable X25519MLKEM768: OpenSSL 3.5+, recent nginx/Caddy, or a CDN with PQC (Cloudflare already offers it). "
                   "This protects traffic against 'harvest now, decrypt later'.",
        })
    if r.tls_version and r.tls_version != "TLSv1.3":
        r.findings.append({
            "id": "TLS-VERSION", "severity": "medium",
            "title": f"Connection negotiated with {r.tls_version}",
            "fix": "Enable TLS 1.3; post-quantum key exchange is only available in TLS 1.3.",
        })
    alg = r.cert_algorithm or ""
    if alg.startswith("RSA") and (r.cert_key_bits or 0) < 2048:
        r.findings.append({
            "id": "CERT-RSA-WEAK", "severity": "high",
            "title": f"RSA certificate with a short key ({r.cert_key_bits} bits)",
            "fix": "Reissue the certificate with ECDSA P-256 or RSA 3072+.",
        })
    r.findings.append({
        "id": "CERT-CLASSICAL", "severity": "low",
        "title": f"Certificate public key: {alg}",
        "fix": "Expected today: ML-DSA certificates are not yet accepted by browsers. "
               "Plan the switch once certificate authorities offer them.",
    })
