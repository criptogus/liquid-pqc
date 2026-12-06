import os
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from liquid_pqc.tls_scan import probe_pq_group, scan_host


@pytest.mark.parametrize('output,rc', [
    ('', 0),
    ('ServerHello X25519MLKEM768', 0),
    ('CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nVerification: OK\nNegotiated TLS1.3 group: X25519MLKEM768', 1),
    ('CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nVerification: OK\nNegotiated TLS1.3 group: X25519', 0),
    ('CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nVerification error: self-signed certificate\nNegotiated TLS1.3 group: X25519MLKEM768', 0),
    ('Call to SSL_CONF_cmd(-groups, X25519MLKEM768) failed', 1),
])
def test_incomplete_or_unverified_probe_is_inconclusive(output, rc):
    with patch('liquid_pqc.tls_scan.subprocess.run', return_value=subprocess.CompletedProcess([], rc, '', output)):
        assert probe_pq_group('localhost', 0x11EC).status == 'inconclusive'


@pytest.mark.parametrize('exc', [FileNotFoundError(), subprocess.TimeoutExpired('openssl', 1)])
def test_backend_failure_is_not_unsupported(exc):
    with patch('liquid_pqc.tls_scan.subprocess.run', side_effect=exc):
        assert probe_pq_group('localhost', 0x11EC).status == 'inconclusive'


def test_probe_enforces_trust_hostname_group_and_timeout():
    output = 'CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nVerification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\n'
    with patch('liquid_pqc.tls_scan.subprocess.run', return_value=subprocess.CompletedProcess([], 0, '', output)) as run:
        assert probe_pq_group('localhost', 0x11EC, 8443, 2, '/openssl', '/ca.pem').status == 'supported'
    args = run.call_args.args[0]
    assert '-verify_return_error' in args and '-verify_hostname' in args
    assert args[args.index('-connect') + 1] == 'localhost:8443'
    assert args[args.index('-groups') + 1] == 'X25519MLKEM768'
    assert args[args.index('-CAfile') + 1] == '/ca.pem'
    assert run.call_args.kwargs['timeout'] == 2


@pytest.fixture(scope='module')
def openssl():
    executable = os.environ.get('LIQUID_PQC_TEST_OPENSSL', shutil.which('openssl') or 'openssl')
    try:
        groups = subprocess.run([executable, 'list', '-tls1_3', '-tls-groups'], capture_output=True, text=True, check=True).stdout
        assert all(g in groups for g in ('X25519MLKEM768', 'SecP256r1MLKEM768'))
    except (OSError, subprocess.CalledProcessError, AssertionError):
        if os.environ.get('LIQUID_PQC_REQUIRE_TLS_TESTS') == '1':
            pytest.fail('OpenSSL with both PQ groups is required')
        pytest.skip('TLS integration requires OpenSSL 3.5+; set LIQUID_PQC_TEST_OPENSSL')
    return executable


@pytest.fixture
def certificate(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    keyfile, certfile = tmp_path / 'key.pem', tmp_path / 'cert.pem'
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(keyfile), str(certfile)


@contextmanager
def server(openssl, certificate, group, version='-tls1_3'):
    key, cert = certificate
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen([openssl, 's_server', '-accept', f'127.0.0.1:{port}', '-cert', cert,
                             '-key', key, '-groups', group, version, '-www', '-quiet'],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 5
        while True:
            if proc.poll() is not None: pytest.fail('TLS fixture exited')
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.2): break
            except OSError:
                if time.monotonic() > deadline: pytest.fail('TLS fixture did not start')
                time.sleep(.02)
        yield port
    finally:
        proc.terminate()
        try: proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait()


@pytest.mark.integration
@pytest.mark.parametrize('code,group', [(0x11EC, 'X25519MLKEM768'), (0x11EB, 'SecP256r1MLKEM768')])
def test_real_authenticated_hybrid_handshake(openssl, certificate, code, group):
    with server(openssl, certificate, group) as port:
        result = probe_pq_group('localhost', code, port, openssl=openssl, cafile=certificate[1])
        assert result.status == 'supported', result


@pytest.mark.integration
def test_real_classical_server_rejects_pq(openssl, certificate):
    with server(openssl, certificate, 'X25519') as port:
        result = scan_host(f'https://localhost:{port}/', openssl=openssl, cafile=certificate[1])
        assert result.status == 'complete', result
        assert result.pq_hybrid_group is None
        assert all(p.status == 'rejected' for p in result.probes)


@pytest.mark.integration
def test_real_untrusted_and_wrong_hostname_rejected(openssl, certificate):
    with server(openssl, certificate, 'X25519MLKEM768') as port:
        assert probe_pq_group('localhost', 0x11EC, port, openssl=openssl).status == 'inconclusive'
        assert probe_pq_group('127.0.0.1', 0x11EC, port, openssl=openssl, cafile=certificate[1]).status == 'inconclusive'


@pytest.mark.integration
def test_real_truncated_serverhello_is_not_pqc(openssl):
    import threading
    # One malformed ServerHello, like the response accepted by the old manual parser.
    import struct
    ext = struct.pack('!HHH', 51, 2, 0x11EC)
    body = b'\x03\x03' + b'R' * 32 + b'\x00\x13\x01\x00' + struct.pack('!H', len(ext)) + ext
    handshake = b'\x02' + len(body).to_bytes(3, 'big') + body
    wire = b'\x16\x03\x03' + len(handshake).to_bytes(2, 'big') + handshake
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0)); listener.listen(); listener.settimeout(5)
        port = listener.getsockname()[1]
        def respond():
            with listener.accept()[0] as conn:
                conn.settimeout(3); conn.recv(8192); conn.sendall(wire)
        thread = threading.Thread(target=respond)
        thread.start()
        try:
            result = probe_pq_group('localhost', 0x11EC, port, timeout=3, openssl=openssl)
            assert result.status == 'inconclusive'
        finally: thread.join(timeout=5)


@pytest.mark.integration
def test_real_scan_host_finds_pq_and_handles_missing_backend(openssl, certificate):
    with server(openssl, certificate, 'X25519MLKEM768:X25519') as port:
        result = scan_host(f'localhost:{port}', openssl=openssl, cafile=certificate[1])
        assert result.status == 'complete' and result.pq_hybrid_group == 'X25519MLKEM768', result
        result = scan_host(f'localhost:{port}', openssl='/nonexistent/openssl', cafile=certificate[1])
        assert result.status == 'inconclusive' and result.error
        assert not any(f['id'] == 'TLS-PQ-MISSING' for f in result.findings)


@pytest.mark.parametrize('target', ['https://', 'https://user:pass@host', 'ftp://localhost', 'https://localhost:bad'])
def test_invalid_target_is_operational_error(target):
    result = scan_host(target)
    assert result.error and result.status == 'inconclusive'


@pytest.mark.integration
@pytest.mark.parametrize('group', ['X25519', 'X25519MLKEM768'])
def test_scan_does_not_require_python_tls13(openssl, certificate, group):
    # Reproduce Apple Python/LibreSSL even on CI with a modern Python TLS stack.
    with server(openssl, certificate, group) as port:
        with patch('ssl.create_default_context', side_effect=AssertionError('Python TLS must not be used')):
            result = scan_host(f'localhost:{port}', openssl=openssl, cafile=certificate[1])
    assert result.status == 'complete', result
    assert result.tls_version == 'TLSv1.3'
    assert result.cert_algorithm == 'RSA' and result.cert_key_bits == 2048
    assert result.pq_hybrid_group == (None if group == 'X25519' else group)


@pytest.mark.integration
def test_certificate_retrieval_enforces_trust_and_identity(openssl, certificate):
    with server(openssl, certificate, 'X25519MLKEM768:X25519') as port:
        for target, cafile in [('localhost', None), ('127.0.0.1', certificate[1])]:
            result = scan_host(f'{target}:{port}', openssl=openssl, cafile=cafile)
            assert result.status == 'inconclusive' and result.error
            assert not result.reachable and not result.probes and not result.findings


def certificate_output(certificate, protocol='TLSv1.3'):
    from pathlib import Path
    return (Path(certificate[1]).read_text() + f'\nNew, {protocol}, Cipher is TLS_AES_256_GCM_SHA384\n'
            'Verify return code: 0 (ok)\n')


@pytest.mark.parametrize('change,rc', [
    ('missing_certificate', 0), ('malformed_certificate', 0),
    ('missing_protocol', 0), ('missing_verification', 0),
    ('untrusted', 0), ('no_cipher', 0), ('valid', 1),
])
def test_certificate_handshake_requires_complete_authenticated_evidence(certificate, change, rc):
    output = certificate_output(certificate)
    if change == 'missing_certificate':
        output = output[output.index('New,'):]
    elif change == 'malformed_certificate':
        output = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' + output[output.index('New,'):]
    elif change == 'missing_protocol':
        output = output.replace('New, TLSv1.3', 'Unconfirmed')
    elif change == 'missing_verification':
        output = output.replace('Verify return code: 0 (ok)', '')
    elif change == 'untrusted':
        output = output.replace('Verify return code: 0 (ok)', 'Verify return code: 18 (self-signed certificate)')
    elif change == 'no_cipher':
        output = output.replace('TLS_AES_256_GCM_SHA384', '(NONE)')
    with patch('liquid_pqc.tls_scan.subprocess.run', return_value=subprocess.CompletedProcess([], rc, output, '')) as run:
        result = scan_host('localhost', openssl='/chosen/openssl', cafile=certificate[1])
    assert result.status == 'inconclusive' and result.error
    assert not result.reachable and not result.findings and not result.probes
    assert run.call_count == 1


@pytest.mark.parametrize('exc', [FileNotFoundError(), subprocess.TimeoutExpired('openssl', 1)])
def test_certificate_backend_failure_stays_inconclusive(exc):
    with patch('liquid_pqc.tls_scan.subprocess.run', side_effect=exc):
        result = scan_host('localhost')
    assert result.status == 'inconclusive' and result.error
    assert not result.findings and not result.probes


@pytest.mark.parametrize('host,endpoint,verify', [
    ('localhost', 'localhost:8443', '-verify_hostname'),
    ('127.0.0.1', '127.0.0.1:8443', '-verify_ip'),
    ('[::1]', '[::1]:8443', '-verify_ip'),
])
def test_certificate_command_uses_selected_backend_and_identity(certificate, host, endpoint, verify):
    from liquid_pqc.tls_scan import ProbeResult
    with patch('liquid_pqc.tls_scan.subprocess.run', return_value=subprocess.CompletedProcess([], 0, certificate_output(certificate), '')) as run:
        with patch('liquid_pqc.tls_scan.probe_pq_group', return_value=ProbeResult('X25519MLKEM768', 'supported', 'verified')):
            result = scan_host(f'{host}:8443', timeout=2, openssl='/selected/openssl', cafile=certificate[1])
    assert result.status == 'complete'
    command = run.call_args.args[0]
    assert command[0] == '/selected/openssl'
    assert command[command.index('-connect') + 1] == endpoint
    assert verify in command and '-verify_return_error' in command
    assert command[command.index('-CAfile') + 1] == certificate[1]
    assert '-showcerts' in command and '-no_ign_eof' in command
    assert run.call_args.kwargs['timeout'] == 2


@pytest.mark.integration
def test_tls12_metadata_is_preserved(openssl, certificate):
    with server(openssl, certificate, 'X25519', version='-tls1_2') as port:
        result = scan_host(f'localhost:{port}', openssl=openssl, cafile=certificate[1])
    assert result.status == 'complete', result
    assert result.tls_version == 'TLSv1.2'
    assert any(f['id'] == 'TLS-VERSION' for f in result.findings)
    assert result.pq_hybrid_group is None
