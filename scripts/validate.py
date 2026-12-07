"""One-command release checks. Exit 0=validated, 1=failed, 2=runner error."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import venv
import xml.etree.ElementTree as ET


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--openssl', required=True, help='OpenSSL 3.5+ executable')
    parser.add_argument('--output', required=True, type=Path, help='Aggregate JSON report')
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    env = dict(os.environ, LIQUID_PQC_TEST_OPENSSL=args.openssl, LIQUID_PQC_REQUIRE_TLS_TESTS='1')
    env.pop('PYTHONPATH', None)
    checks = []
    with tempfile.TemporaryDirectory(prefix='liquid-pqc-validation-') as temp:
        work = Path(temp)
        def run(name, command, cwd=repo):
            proc = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True)
            checks.append({'name': name, 'exit_code': proc.returncode,
                           'output': (proc.stdout + proc.stderr)[-16000:]})
            print(f'{name}: {"PASS" if proc.returncode == 0 else "FAIL"}', flush=True)
            return proc.returncode == 0
        junit = work / 'tests.xml'
        run('tests', [sys.executable, '-m', 'pytest', '-q', '--tb=short', f'--junitxml={junit}'])
        if junit.exists():
            cases = list(ET.parse(junit).iter('testcase'))
            skipped = sum(c.find('skipped') is not None for c in cases)
            checks.append({'name': 'nonempty_tests_without_skips', 'exit_code': 0 if cases and not skipped else 1,
                           'tests': len(cases), 'skipped': skipped})
        else:
            checks.append({'name': 'nonempty_tests_without_skips', 'exit_code': 1})
        dist = work / 'dist'
        if run('build', [sys.executable, '-m', 'build', '--outdir', str(dist)]):
            wheels = list(dist.glob('*.whl'))
            if len(wheels) != 1:
                checks.append({'name': 'wheel_exists', 'exit_code': 1})
            else:
                target = work / 'venv'
                venv.EnvBuilder(with_pip=True).create(target)
                python = str(target / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python'))
                if run('install_wheel', [python, '-m', 'pip', 'install', str(wheels[0])], work):
                    clean = work / 'source'; clean.mkdir(); (clean / 'app.py').write_text('print("hello")\n')
                    code = ('import io,json,contextlib; from liquid_pqc.cli import main; '
                            'out=io.StringIO(); '\
                            '\nwith contextlib.redirect_stdout(out): rc=main(["--path", "source", "--json"])'\
                            '\nr=json.loads(out.getvalue()); assert rc==0 and r["status"]=="complete" and r["score"]==100')
                    run('installed_wheel_cli', [python, '-c', code], work)
                    code = ('import io,json,contextlib; from liquid_pqc.cli import main; out=io.StringIO(); '\
                            '\nwith contextlib.redirect_stdout(out): rc=main(["--path", "missing", "--json"])'\
                            '\nr=json.loads(out.getvalue()); assert rc==2 and r["score"] is None')
                    run('installed_wheel_rejects_missing_path', [python, '-c', code], work)
                    code = """
import json
from pathlib import Path
from liquid_pqc.cli import main
source = Path('source/app.py')
source.write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")\\n')
assert main(['--path', 'source', '--write-baseline', 'baseline.json']) == 0
args = ['--path', 'source', '--baseline', 'baseline.json', '--fail-on-new',
        '--sarif', 'scan.sarif', '--sarif-root', '.']
assert main(args) == 0
source.write_text('import jwt; jwt.encode(payload, key, algorithm="RS256")\\njwt.encode(payload, key, algorithm="ES256")\\n')
assert main(args) == 1
report = json.loads(Path('scan.sarif').read_text())
assert {r['baselineState'] for r in report['runs'][0]['results']} == {'new', 'unchanged'}
"""
                    run('installed_wheel_baseline_and_sarif', [python, '-c', code], work)
                    code = """
from pathlib import Path
from liquid_pqc.code_scan import scan_code
source = Path('source/app.py')
source.write_text('# hashlib.md5(data)\\nexample = "RSA.generate(2048)"\\n')
result = scan_code('source')
assert result.status == 'complete' and result.findings == []
source.write_text('from hashlib import md5 as digest\\ndigest(data)\\n')
result = scan_code('source')
assert [f.rule_id for f in result.findings] == ['WEAK-HASH']
source.write_text('import hashlib\\nhashlib.md5(\\n')
assert scan_code('source').status == 'inconclusive'
"""
                    run('installed_wheel_python_ast', [python, '-c', code], work)
                    code = """
from pathlib import Path
from liquid_pqc.code_scan import scan_code
root = Path('js-source'); root.mkdir()
source = root / 'app.tsx'
source.write_text("import {createHash as h} from 'crypto'; const C=()=> <div>createECDH('example'){h('md5')}</div>;")
result = scan_code(str(root))
assert result.status == 'complete' and result.typescript_files_scanned == 1
assert [f.rule_id for f in result.findings] == ['WEAK-HASH']
source.write_text("// createHash('md5')\\nconst example = `createECDH('x')`; ")
assert scan_code(str(root)).findings == []
source.write_text('const = ;')
assert scan_code(str(root)).status == 'inconclusive'
"""
                    run('installed_wheel_javascript_typescript_ast', [python, '-c', code], work)
                    code = """
from pathlib import Path
from liquid_pqc.code_scan import scan_code
source = Path('js-source/app.tsx')
source.write_text("import {SignJWT as Sign} from 'jose'; const alg='RS256'; new Sign({}).setProtectedHeader({alg}).sign(key); crypto.subtle.digest('SHA-1',data)")
result = scan_code('js-source')
assert result.status == 'complete'
assert {f.rule_id for f in result.findings} == {'RSA-SIGN', 'WEAK-HASH'}
source.write_text("import {SignJWT} from 'jose'; new SignJWT({}).setProtectedHeader({alg:'RS256'}); function f(crypto) {crypto.subtle.digest('SHA-1',data)}; crypto.subtle.encrypt({name:'AES-CTR',length:128,counter},key,data)")
result = scan_code('js-source')
assert result.status == 'complete' and result.findings == []
"""
                    run('installed_wheel_webcrypto_and_jose', [python, '-c', code], work)
                    code = """
from pathlib import Path
from liquid_pqc.code_scan import scan_code
source = Path('js-source/app.tsx')
source.write_text("import {FlattenedEncrypt} from 'jose'; const b=new FlattenedEncrypt(data); const alias=b; b.setProtectedHeader({enc:'A128GCM'}); alias.setUnprotectedHeader({alg:'RSA-OAEP-256'}); b.encrypt(key)")
result = scan_code('js-source')
assert result.status == 'complete'
assert {f.rule_id for f in result.findings} == {'RSA-ENCRYPT', 'AES-128'}
source.write_text("import {FlattenedSign} from 'jose'; const b=new FlattenedSign(data); if(flag) b.setUnprotectedHeader({alg:'RS256'}); b.sign(key)")
assert scan_code('js-source').findings == []
source.write_text("import {FlattenedSign} from 'jose'; const b=new FlattenedSign(data); b.setProtectedHeader({alg:'RS256'}); b.setUnprotectedHeader({alg:'RS256'}); b.sign(key)")
assert scan_code('js-source').findings == []
"""
                    run('installed_wheel_staged_jose_builders', [python, '-c', code], work)
                    code = """
from pathlib import Path
from liquid_pqc.code_scan import scan_code
source = Path('js-source/app.tsx')
source.write_text("import {GeneralSign} from 'jose'; const g=new GeneralSign(data); g.addSignature(k1).setProtectedHeader({alg:'RS256'}); g.addSignature(k2).setUnprotectedHeader({alg:'ES256'}); g.sign()")
result = scan_code('js-source')
assert result.status == 'complete' and {f.rule_id for f in result.findings} == {'RSA-SIGN', 'ECDSA-SIGN'}
source.write_text("import {GeneralEncrypt} from 'jose'; new GeneralEncrypt(data).setProtectedHeader({enc:'A128GCM'}).addRecipient(k1).setUnprotectedHeader({alg:'RSA-OAEP'}).addRecipient(k2).setUnprotectedHeader({alg:'ECDH-ES+A256KW'}).encrypt()")
result = scan_code('js-source')
assert result.status == 'complete' and {f.rule_id for f in result.findings} == {'RSA-ENCRYPT', 'ECDH', 'AES-128'}
source.write_text("import {GeneralEncrypt} from 'jose'; new GeneralEncrypt(data).setProtectedHeader({enc:'A128GCM'}).addRecipient(k1).setUnprotectedHeader({alg:'dir'}).addRecipient(k2).setUnprotectedHeader({alg:'RSA-OAEP'}).encrypt()")
assert scan_code('js-source').findings == []
source.write_text("import {GeneralSign} from 'jose'; const g=new GeneralSign(data); const s=g.addSignature(key).setProtectedHeader({alg:'RS256'}); mutate(s); g.sign()")
assert scan_code('js-source').findings == []
"""
                    run('installed_wheel_general_jose_builders', [python, '-c', code], work)
                    code = """
from pathlib import Path
from liquid_pqc.code_scan import scan_code
source = Path('js-source/app.tsx')
source.write_text("import {GeneralEncrypt} from 'jose'; const g=new GeneralEncrypt(data).setProtectedHeader({enc:'A256GCM',crit:['custom'],custom:1}); g.addRecipient(key,{crit:{custom:true}}).setUnprotectedHeader({alg:'ECDH-ES'}).setKeyManagementParameters({apu:new Uint8Array([1])}); g.encrypt()")
result = scan_code('js-source')
assert result.status == 'complete' and [f.rule_id for f in result.findings] == ['ECDH']
source.write_text("import {GeneralSign} from 'jose'; new GeneralSign(data).addSignature(key,{crit:{custom:true}}).setProtectedHeader({alg:'RS256',crit:['custom']}).sign()")
assert scan_code('js-source').findings == []
source.write_text("import {CompactEncrypt} from 'jose'; new CompactEncrypt(data).setProtectedHeader({alg:'A128GCMKW',enc:'A256GCM'}).setKeyManagementParameters({iv:new Uint8Array(16)}).encrypt(key)")
assert scan_code('js-source').findings == []
"""
                    run('installed_wheel_jose_parameters_and_crit', [python, '-c', code], work)
                    code = """
from pathlib import Path
from liquid_pqc.code_scan import scan_code
source = Path('js-source/app.tsx')
prefix = "import * as j from 'jose'; const pair=await j.generateKeyPair('ECDH-ES');\\n"
operation = "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({epk:pair.privateKey}).encrypt(pair.publicKey)"
source.write_text(prefix + operation)
result = scan_code('js-source')
assert result.status == 'complete' and any(f.rule_id == 'ECDH' and f.line == 2 for f in result.findings)
source.write_text(prefix + operation.replace('epk:pair.privateKey', 'epk:pair.publicKey'))
assert not any(f.line == 2 for f in scan_code('js-source').findings)
"""
                    run('installed_wheel_jose_key_propagation', [python, '-c', code], work)
                    code = """
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization as ser
from liquid_pqc.code_scan import scan_code
key = ec.generate_private_key(ec.SECP256R1())
pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
spki = key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
source = Path('js-source/app.tsx')
prefix = "import * as j from 'jose'; const epk=await j.importPKCS8("+json.dumps(pem)+",'ECDH-ES'); const recipient=await j.importSPKI("+json.dumps(spki)+",'ECDH-ES');\\n"
operation = "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({epk}).encrypt(recipient);"
source.write_text(prefix+operation)
result = scan_code('js-source')
assert result.status == 'complete' and any(f.rule_id=='ECDH' and f.line==2 for f in result.findings)
source.write_text(prefix+operation.replace('{epk}', '{epk:recipient}'))
assert not any(f.line==2 for f in scan_code('js-source').findings)
source.write_text("import * as j from 'jose'; const key=await j.importJWK({kty:'EC',crv:'P-256',x:'example',y:'example'},'ES256'); new j.SignJWT({}).setProtectedHeader({alg:'ES256'}).sign(key);")
assert scan_code('js-source').findings == []
"""
                    run('installed_wheel_jose_imported_keys', [python, '-c', code], work)
                    code = """
import json
from pathlib import Path
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization as ser, hashes
from liquid_pqc.code_scan import scan_code
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Installed X509 fixture')])
now = datetime.now(timezone.utc)
cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now-timedelta(days=2)).not_valid_after(now-timedelta(days=1)).sign(key, hashes.SHA256())
pem = cert.public_bytes(ser.Encoding.PEM).decode()
source = Path('js-source/app.tsx')
prefix = "import * as j from 'jose'; const recipient=await j.importX509("+json.dumps(pem)+",'ECDH-ES'); const pair=await j.generateKeyPair('ECDH-ES');\\n"
operation = "new j.CompactEncrypt(data).setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).setKeyManagementParameters({epk:pair.privateKey}).encrypt(recipient);"
source.write_text(prefix+operation)
result = scan_code('js-source')
assert result.status == 'complete' and any(f.rule_id=='ECDH' and f.line==2 for f in result.findings)
source.write_text(prefix+operation.replace('epk:pair.privateKey','epk:recipient'))
assert not any(f.line==2 for f in scan_code('js-source').findings)
source.write_text("import * as j from 'jose'; const key=await j.importX509('example','RS256'); new j.SignJWT({}).setProtectedHeader({alg:'RS256'}).sign(key);")
assert scan_code('js-source').findings == []
"""
                    run('installed_wheel_jose_x509', [python, '-c', code], work)
    failed = sum(c['exit_code'] != 0 for c in checks)
    report = {'checks': checks, 'total': len(checks), 'failed': failed, 'passed': len(checks) - failed}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{report["passed"]}/{report["total"]} checks passed; report: {args.output}')
    return 1 if failed or not checks else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'Validation runner error: {exc}', file=sys.stderr)
        sys.exit(2)
