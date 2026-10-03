"""Run current-source report/window tests detached; preserve actual Observer JSON."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
build_id, run_id = sys.argv[1:3]
build = root / "build/v0.3/n9-20261003" / build_id
out = root / "artifacts/v0.3/n9-20261003" / run_id
out.mkdir(parents=True, exist_ok=False)
manifest_path = root / "artifacts/v0.3/n9-20261003" / build_id / "result.json"
manifest = json.loads(manifest_path.read_text())
build = Path(manifest['buildDirectory'])

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

assert manifest['status'] == 'PASS'
assert all(digest(Path(row['path'])) == row['sha256'] for row in manifest['inputs']), 'Source drift'
result = {'kind': 'N9_CURRENT_FOCUSED', 'status': 'IN_PROGRESS', 'targetAttach': 'NOT_RUN',
          'levels': ['TEST_SEAM', 'ACTUAL_SELF_OBSERVER_NO_ATTACH'], 'runs': [],
          'buildManifest': {'path': str(manifest_path), 'sha256': digest(manifest_path)},
          'runnerSHA256': digest(Path(__file__))}

def save():
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')

save()
for name in ('trace_report_tests', 'trace_report_window_tests'):
    binary = build / 'Release' / (name + '.exe')
    recorded = next(row for row in manifest['binaries'] if Path(row['path']) == binary)
    assert digest(binary) == recorded['sha256'], 'Binary drift'
    command = [str(binary), '--no-colors', '--reporters=xml', '--no-path-filenames']
    with (out / (name + '.xml')).open('wb') as log:
        rc = subprocess.run(command, cwd=root, stdout=log, stderr=subprocess.STDOUT,
                            creationflags=subprocess.DETACHED_PROCESS, timeout=60).returncode
    test = ET.parse(out / (name + '.xml')).getroot()
    result['runs'].append({'binary': recorded, 'command': command, 'exitCode': rc,
                          'cases': test.find('OverallResultsTestCases').attrib,
                          'assertions': test.find('OverallResultsAsserts').attrib})
    save()
    if name == 'trace_report_tests' and (build / 'report-focused-evidence').exists():
        shutil.copytree(build / 'report-focused-evidence', out / 'producer')
    if rc:
        result['status'] = 'FAIL'
        save()
        print(json.dumps({'status': 'FAIL', 'evidence': str(out)}))
        sys.exit(rc)
assert all(digest(Path(row['path'])) == row['sha256'] for row in manifest['inputs']), 'Source drift during tests'
result['status'] = 'PASS'
save()
print(json.dumps({'status': 'PASS', 'evidence': str(out), 'runs': result['runs']}))
