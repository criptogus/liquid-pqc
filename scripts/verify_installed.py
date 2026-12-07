"""Verify an installed CLI without importing a repository checkout.

Usage: python verify_installed.py --python VENV/bin/python --tests COPIED_TESTS
       --openssl OPENSSL --output REPORT.json
Exit 0: all checks passed; 1: failed checks; 2: invalid input/runner failure.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('python', 'tests', 'openssl', 'output'):
        p.add_argument('--' + name, required=True, type=Path)
    p.add_argument('--expected-commit', required=True, help='Exact GitHub commit installed in the venv')
    a = p.parse_args()
    a.python, a.tests, a.openssl, a.output = (v.absolute() for v in (a.python, a.tests, a.openssl, a.output))
    if not a.tests.is_dir() or not a.python.is_file() or not a.openssl.is_file():
        p.error('Python, copied tests, and OpenSSL must exist')
    checks = []
    env = dict(os.environ, LIQUID_PQC_TEST_OPENSSL=str(a.openssl), LIQUID_PQC_REQUIRE_TLS_TESTS='1')
    env.pop('PYTHONPATH', None)
    with tempfile.TemporaryDirectory(prefix='liquid-pqc-installed-') as temp:
        work = Path(temp)
        def run(name, args, expected=0):
            r = subprocess.run([str(a.python), *args], cwd=work, env=env, capture_output=True, text=True, timeout=180)
            checks.append(dict(name=name, passed=r.returncode == expected, exit_code=r.returncode, expected=expected, stdout=r.stdout, stderr=r.stderr))
            return r
        provenance = run('installed_provenance', ['-c', 'import importlib.metadata as m,json,ssl,sys,liquid_pqc; print(json.dumps(dict(python=sys.version,tls=ssl.OPENSSL_VERSION,tls13=ssl.HAS_TLSv1_3,module=liquid_pqc.__file__,distribution=json.loads(m.distribution("liquid-pqc").read_text("direct_url.json")))))'])
        installed = json.loads(provenance.stdout)
        matches = installed['distribution'].get('vcs_info', {}).get('commit_id') == a.expected_commit
        checks.append(dict(name='expected_commit', passed=matches, expected=a.expected_commit))
        run('dependencies', ['-m', 'pip', 'check'])
        junit = work / 'tests.xml'
        run('installed_package_tests', ['-m', 'pytest', str(a.tests), '--import-mode=importlib', '-q', '-o', 'markers=integration: local TLS handshake', '--junitxml=' + str(junit)])
        cases = list(ET.parse(junit).iter('testcase'))
        counts = dict(total=len(cases), skipped=sum(c.find('skipped') is not None for c in cases), failures=sum(c.find('failure') is not None or c.find('error') is not None for c in cases))
        checks.append(dict(name='nonempty_tests_without_skips', passed=bool(cases) and not counts['skipped'], **counts))
        cli = a.python.parent / 'liquid-pqc'
        # Exercise the generated console entry point, not only the Python API.
        def command(name, args, expected=0):
            r = subprocess.run([str(cli), *args], cwd=work, env=env, capture_output=True, text=True, timeout=60)
            checks.append(dict(name=name, passed=r.returncode == expected, exit_code=r.returncode, expected=expected, stdout=r.stdout, stderr=r.stderr))
            return r
        command('help', ['--help'])
        command('version', ['--version'])
        source = work / 'source'; source.mkdir()
        app = source / 'app.ts'
        app.write_text("// crypto.createHash('md5')\nconst example = `RSA.generate(2048)`;\n")
        clean = command('clean_source', ['--path', 'source', '--json'])
        checks.append(dict(name='clean_score', passed=json.loads(clean.stdout)['score'] == 100))
        # Exercise imports through the installed CLI without requiring Node.
        fixture = run('import_fixture', ['-c', "import json; from datetime import datetime,timedelta,timezone; from cryptography import x509; from cryptography.x509.oid import NameOID; from cryptography.hazmat.primitives.asymmetric import ec; from cryptography.hazmat.primitives import serialization as s,hashes; k=ec.generate_private_key(ec.SECP256R1()); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Installed fixture')]); now=datetime.now(timezone.utc); c=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(now-timedelta(days=2)).not_valid_after(now-timedelta(days=1)).sign(k,hashes.SHA256()); print(json.dumps(dict(private=k.private_bytes(s.Encoding.PEM,s.PrivateFormat.PKCS8,s.NoEncryption()).decode(),certificate=c.public_bytes(s.Encoding.PEM).decode())))"])
        keys = json.loads(fixture.stdout)
        # Synthetic fixture material is not useful report evidence.
        checks[-1]['stdout'] = '[generated test key fixture redacted]'
        app.write_text("import * as j from 'jose';\nconst epk=await j.importPKCS8(" + json.dumps(keys['private']) + ",'ECDH-ES'); const recipient=await j.importX509(" + json.dumps(keys['certificate']) + ",'ECDH-ES');\nnew j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({epk}).encrypt(recipient);\n")
        command('baseline_create', ['--path', 'source', '--write-baseline', 'baseline.json'])
        flags = ['--path', 'source', '--baseline', 'baseline.json', '--fail-on-new', '--sarif', 'scan.sarif', '--cbom', 'cbom.json', '--json']
        command('baseline_unchanged', flags)
        app.write_text(app.read_text() + "crypto.subtle.digest('SHA-1', data);\n")
        command('baseline_new_risk', flags, 1)
        run('export_schemas', ['-c', 'import json,jsonschema; from pathlib import Path; root=Path(' + repr(str(a.tests / 'schemas')) + '); jsonschema.validate(json.load(open("scan.sarif")),json.loads((root/"sarif-2.1.0.json").read_text())); jsonschema.validate(json.load(open("cbom.json")),json.loads((root/"bom-1.6.schema.json").read_text()))'])
        prior = {name:(work/name).read_bytes() for name in ('scan.sarif','cbom.json')}
        app.write_text('const = ;')
        command('syntax_error', flags, 2)
        checks.append(dict(name='incomplete_preserves_exports', passed=all((work/name).read_bytes()==data for name,data in prior.items())))
    report = dict(checks=checks, total=len(checks), failed=sum(not c['passed'] for c in checks))
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(total=report['total'],failed=report['failed'],tests=counts,report=str(a.output))))
    return int(bool(report['failed']))


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as exc:
        print('Verification runner error:', exc)
        raise SystemExit(2)
