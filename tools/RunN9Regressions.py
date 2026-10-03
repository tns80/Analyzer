"""Affected current-source offline/Observer regressions; no target attach."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET
from ProvisionN9Fixtures import preflight

root = Path(__file__).resolve().parents[1]
build_id, run_id = sys.argv[1:3]
build = root / 'build/v0.3/n9-20261003' / build_id
out = root / 'artifacts/v0.3/n9-20261003' / run_id
out.mkdir(parents=True, exist_ok=False)
manifest_path = root / 'artifacts/v0.3/n9-20261003' / build_id / 'result.json'
manifest = json.loads(manifest_path.read_text())
build = Path(manifest.get('buildDirectory', str(build)))

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

result = {'kind': 'N9_AFFECTED_REGRESSION', 'status': 'IN_PROGRESS', 'targetAttach': 'NOT_RUN',
          'buildManifest': {'path': str(manifest_path), 'sha256': digest(manifest_path)},
          'runnerSHA256': digest(Path(__file__)), 'groups': []}

def save():
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')

save()
try:
    assert manifest['status'] == 'PASS'
    assert all(digest(Path(row['path'])) == row['sha256'] for row in manifest['inputs']), 'Current source drift'
    fixture_ref = manifest['fixtureManifest']
    fixture_path = Path(fixture_ref['path'])
    assert digest(fixture_path) == fixture_ref['sha256'], 'Fixture manifest drift'
    fixtures = json.loads(fixture_path.read_text())
    result['fixturePreflight'] = preflight(build.parent, fixtures)
    result['fixtureManifest'] = fixture_ref
    result['toolchain'] = fixtures['toolchain']
    result['sourceHashes'] = manifest['inputs']
    result['binaryHashes'] = manifest['binaries']
    (out/'fixture-manifest.json').write_text(json.dumps(fixtures, indent=2)+'\n', encoding='utf-8')
    (out/'source-binary-manifest.json').write_text(json.dumps({'sources': manifest['inputs'], 'binaries': manifest['binaries']}, indent=2)+'\n', encoding='utf-8')
    save()
except Exception as error:
    result['status'] = 'FAIL'
    result['classification'] = 'REGRESSION_PRECONDITION_FAILED'
    result['error'] = str(error)
    save()
    print(json.dumps({'status': 'FAIL', 'classification': result['classification'], 'productTestExecution': 'NOT_RUN'}))
    raise SystemExit(1)
groups = [('CORE-REGRESSION', 'analyzer_tests'), ('RUNTIME-UNIT', 'runtime_unit_diagnostic'),
          ('TRACE-NORMALIZED', 'trace_tests'), ('TRACE-IDENTITY', 'trace_identity_tests'),
          ('TRACE-SELECTION', 'trace_selection_tests'), ('TRACE-PREPARATION', 'trace_preparation_tests'),
          ('TRACE-WIRE', 'trace_wire_tests'), ('TRACE-INTERFACE-TYPES', 'trace_interface_types'),
          ('TRACE-WIRE-PIPE', 'trace_wire_pipe_tests')]
for name, stem in groups:
    binary = build / 'Release' / (stem + '.exe')
    recorded = next(row for row in manifest['binaries'] if Path(row['path']) == binary)
    assert digest(binary) == recorded['sha256']
    if name == 'RUNTIME-UNIT':
        command = [sys.executable, str(root / 'tests/runtime_unit_runner.py'), str(binary), str(out / 'runtime-unit')]
    else:
        command = [str(binary)]
        if name == 'TRACE-WIRE-PIPE':
            command += [str(out / 'wire-pipe')]
        elif name != 'TRACE-INTERFACE-TYPES':
            command += ['--no-colors', '--reporters=xml', '--no-path-filenames']
    with (out / (name + '.log')).open('wb') as log:
        completed = subprocess.run(command, cwd=build, stdout=log, stderr=subprocess.STDOUT,
                                   creationflags=subprocess.DETACHED_PROCESS, timeout=90)
    row = {'id': name, 'binary': recorded, 'command': command, 'exitCode': completed.returncode,
           'status': 'PASS' if completed.returncode == 0 else 'FAIL'}
    if name not in ('RUNTIME-UNIT', 'TRACE-WIRE-PIPE', 'TRACE-INTERFACE-TYPES'):
        test = ET.parse(out / (name + '.log')).getroot()
        row['cases'] = test.find('OverallResultsTestCases').attrib
        row['assertions'] = test.find('OverallResultsAsserts').attrib
    result['groups'].append(row)
    save()
    print(json.dumps({'group': name, 'status': row['status']}), flush=True)
    if completed.returncode:
        result['status'] = 'FAIL'
        save()
        sys.exit(completed.returncode)
assert all(digest(Path(row['path'])) == row['sha256'] for row in manifest['inputs']), 'Source drift during regression'
result['status'] = 'PASS'
save()
print(json.dumps({'status': 'PASS', 'groups': len(result['groups']), 'evidence': str(out)}))
