"""TLS scanner: certificate algorithm and post-quantum hybrid key exchange support."""
from __future__ import annotations

import os
import socket
import ssl
import struct
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# IANA TLS group codepoints for hybrid post-quantum key exchange
PQ_GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
}

ML_KEM_Q = 3329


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


def _fake_mlkem768_encap_key() -> bytes:
    """Random but well-formed ML-KEM-768 encapsulation key (passes modulus check)."""
    coeffs = [int.from_bytes(os.urandom(2), "big") % ML_KEM_Q for _ in range(768)]
    packed = bytearray()
    for i in range(0, 768, 2):
        a, b = coeffs[i], coeffs[i + 1]
        packed += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    return bytes(packed) + os.urandom(32)


def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def _client_hello(host: str, group: int) -> bytes:
    sni = host.encode()
    server_name = _ext(0x0000, struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni)
    groups = _ext(0x000A, struct.pack("!HH", 2, group))
    sig_algs_list = [0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807]
    sig_algs = _ext(0x000D, struct.pack("!H", 2 * len(sig_algs_list)) + b"".join(struct.pack("!H", s) for s in sig_algs_list))
    versions = _ext(0x002B, bytes([2]) + struct.pack("!H", 0x0304))
    psk_modes = _ext(0x002D, bytes([1, 1]))
    if group == 0x11EC:
        share = _fake_mlkem768_encap_key() + os.urandom(32)
    else:
        share = b"\x04" + os.urandom(64) + _fake_mlkem768_encap_key()
    entry = struct.pack("!HH", group, len(share)) + share
    key_share = _ext(0x0033, struct.pack("!H", len(entry)) + entry)
    alpn_proto = b"http/1.1"
    alpn = _ext(0x0010, struct.pack("!HB", len(alpn_proto) + 1, len(alpn_proto)) + alpn_proto)
    extensions = server_name + groups + sig_algs + versions + psk_modes + key_share + alpn

    ciphers = struct.pack("!HHH", 0x1301, 0x1302, 0x1303)
    body = (
        struct.pack("!H", 0x0303) + os.urandom(32)
        + bytes([32]) + os.urandom(32)
        + struct.pack("!H", len(ciphers)) + ciphers
        + bytes([1, 0])
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = bytes([1]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x01]) + struct.pack("!H", len(handshake)) + handshake


HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def probe_pq_group(host: str, group: int, port: int = 443, timeout: float = 8.0) -> bool:
    """True when the server accepts the hybrid group in a real ServerHello."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(_client_hello(host, group))
        header = _recv_exact(sock, 5)
        if header[0] != 0x16:
            return False
        body = _recv_exact(sock, struct.unpack("!H", header[3:5])[0])
        if body[0] != 2:
            return False
        random = body[6:38]
        if random == HRR_RANDOM:
            return False
        pos = 38
        sid_len = body[pos]
        pos += 1 + sid_len + 2 + 1
        ext_total = struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2
        end = pos + ext_total
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", body[pos:pos + 4])
            data = body[pos + 4:pos + 4 + elen]
            if etype == 0x0033 and len(data) >= 2:
                return struct.unpack("!H", data[:2])[0] == group
            pos += 4 + elen
        return False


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


def scan_host(target: str, port: int = 443, timeout: float = 8.0) -> TlsResult:
    host = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    result = TlsResult(host=host)
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                result.reachable = True
                result.tls_version = tls.version()
                der = tls.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
        result.cert_algorithm, result.cert_key_bits = _cert_info(cert)
        result.cert_issuer = cert.issuer.rfc4514_string()
    except Exception as exc:  # noqa: BLE001 - report any failure to the user
        result.error = f"{type(exc).__name__}: {exc}"
        return result

    for code, name in PQ_GROUPS.items():
        try:
            if probe_pq_group(host, code, port, timeout):
                result.pq_hybrid_group = name
                break
        except Exception:  # noqa: BLE001 - unsupported group simply means "no"
            continue

    _build_findings(result)
    return result


def _build_findings(r: TlsResult) -> None:
    if r.pq_hybrid_group:
        r.findings.append({
            "id": "TLS-PQ-OK", "severity": "info",
            "title": f"Hybrid post-quantum key exchange enabled ({r.pq_hybrid_group})",
            "fix": "Nothing to do. Keep your server and CDN up to date.",
        })
    else:
        r.findings.append({
            "id": "TLS-PQ-MISSING", "severity": "high",
            "title": "Server does not accept post-quantum key exchange (hybrid ML-KEM)",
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
        "title": f"Certificate uses a classical signature ({alg})",
        "fix": "Expected today: ML-DSA certificates are not yet accepted by browsers. "
               "Plan the switch once certificate authorities offer them.",
    })
