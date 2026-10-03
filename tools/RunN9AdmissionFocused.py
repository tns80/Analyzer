"""Fixed current-source admission proof; no target attach or native calls."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
build_id, run_id, phase = sys.argv[1:4]
assert phase in ('wiring', 'ready', 'focused', 'boundary')
out = root / 'artifacts/v0.3/n9-20261003' / run_id
out.mkdir(parents=True, exist_ok=False)
manifest_path = root / 'artifacts/v0.3/n9-20261003' / build_id / 'result.json'
manifest = json.loads(manifest_path.read_text())
build = Path(manifest['buildDirectory'])
binary = build / 'Release/trace_report_admission_tests.exe'

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

assert manifest['status'] == 'PASS'
assert all(digest(Path(x['path'])) == x['sha256'] for x in manifest['inputs']), 'Source drift'
assert digest(binary) == next(x['sha256'] for x in manifest['binaries'] if Path(x['path']) == binary)
command = [str(binary), '--no-colors', '--reporters=xml', '--no-path-filenames', '--abort-after=1']
command += {'wiring': ['--test-case=*policy wiring*'],
            'ready': ['--test-case=*Ready allocation preview exceptions*'],
            'focused': ['--test-case-exclude=*capacity boundary02*,*policy wiring*'],
            'boundary': ['--test-case=*capacity boundary02*']}[phase]
result = {'kind': 'N9_REPORT_ADMISSION_FOCUSED', 'phase': phase, 'status': 'IN_PROGRESS',
          'level': 'TEST_SEAM_WITH_CURRENT_CANONICAL_SERIALIZER', 'targetAttach': 'NOT_RUN',
          'buildManifest': {'path': str(manifest_path), 'sha256': digest(manifest_path)},
          'binary': {'path': str(binary), 'sha256': digest(binary)},
          'runnerSHA256': digest(Path(__file__)), 'command': command}

def save():
    (out/'result.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')

save()
try:
    with (out/'tests.xml').open('wb') as stdout, (out/'stderr.log').open('wb') as stderr:
        result['exitCode'] = subprocess.run(command, cwd=root, stdout=stdout, stderr=stderr,
                                            creationflags=subprocess.DETACHED_PROCESS, timeout=180).returncode
    tree = ET.parse(out/'tests.xml').getroot()
    result['cases'] = tree.find('OverallResultsTestCases').attrib
    result['assertions'] = tree.find('OverallResultsAsserts').attrib
    result['status'] = 'PASS' if result['exitCode'] == 0 else 'FAIL'
except Exception as error:
    result['status'] = 'FAIL'
    result['error'] = str(error)
finally:
    directory = build/'admission-focused-evidence'
    if directory.exists():
        shutil.copytree(directory, out/'producer')
    result['sourceUnchanged'] = all(digest(Path(x['path'])) == x['sha256'] for x in manifest['inputs'])
    result['artifacts'] = [{'path': str(p), 'sha256': digest(p)} for p in sorted(out.rglob('*')) if p.is_file() and p.name != 'result.json']
    save()
print(json.dumps(result))
raise SystemExit(0 if result['status'] == 'PASS' and result['sourceUnchanged'] else 1)
