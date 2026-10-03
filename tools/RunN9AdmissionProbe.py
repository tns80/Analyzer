"""Fixed no-attach boundary review against the exact current Build04 library."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
tag = sys.argv[1]
out = root / 'artifacts/v0.3/n9-20261003' / tag
build = root / 'build/v0.3/n9-20261003' / tag
out.mkdir(parents=True, exist_ok=False)
build.mkdir(parents=True, exist_ok=False)
manifest_path = root / 'artifacts/v0.3/n9-20261003/build-04/result.json'
manifest = json.loads(manifest_path.read_text())
worker_path = root / 'artifacts/v0.3/n8-20261001/worker-default-08/worker-build.json'
worker = json.loads(worker_path.read_text(encoding='utf-8-sig'))
compiler = Path(worker['command'][0])
library = Path(manifest['buildDirectory']) / 'Release/analyzer_test_core.lib'
source = root / 'tests/trace_report_admission_probe.cpp'

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

assert manifest['status'] == 'PASS'
assert all(digest(Path(x['path'])) == x['sha256'] for x in manifest['inputs']), 'Current Build04 source drift'
inputs = [source, Path(__file__).resolve(), manifest_path, worker_path, compiler, library]
frozen = [{'path': str(p), 'sha256': digest(p)} for p in inputs]
binary = build / 'report-admission-probe.exe'
command = [str(compiler), '/nologo', '/std:c++20', '/O2', '/MD', '/EHsc', '/utf-8', '/W4',
           '/DNOMINMAX', '/DWIN32_LEAN_AND_MEAN', '/DUNICODE', '/D_UNICODE', '/DANALYZER_TESTING',
           '/I' + str(root / 'src'), '/I' + str(root / 'third_party'), '/I' + str(root / 'tests'),
           str(source), '/Fe:' + str(binary), '/Fo:' + str(build) + '\\', '/link', str(library),
           'bcrypt.lib', 'version.lib', 'psapi.lib', '/DYNAMICBASE', '/NXCOMPAT']
environment = dict(os.environ)
for key, value in worker['environment'].items():
    if value is None:
        environment.pop(key, None)
    else:
        environment[key] = value
result = {'kind': 'N9_REPORT_ADMISSION_REVIEW', 'status': 'IN_PROGRESS', 'targetAttach': 'NOT_RUN',
          'level': 'TEST_SEAM', 'compileCommand': command, 'inputs': frozen,
          'currentProductBuild': {'path': str(manifest_path), 'sha256': digest(manifest_path)}}

def save():
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')

save()
with (out / 'build.log').open('wb') as log:
    compiled = subprocess.run(command, cwd=build, env=environment, stdout=log, stderr=subprocess.STDOUT,
                              creationflags=subprocess.CREATE_NO_WINDOW)
result['compileExitCode'] = compiled.returncode
if compiled.returncode:
    result['status'] = 'COMPILE_FAIL'
    save()
    raise SystemExit(compiled.returncode)
assert frozen == [{'path': str(p), 'sha256': digest(p)} for p in inputs]
result['binary'] = {'path': str(binary), 'sha256': digest(binary)}
with (out / 'stdout.json').open('wb') as stdout, (out / 'stderr.log').open('wb') as stderr:
    completed = subprocess.run([str(binary)], cwd=root, stdout=stdout, stderr=stderr,
                               creationflags=subprocess.DETACHED_PROCESS, timeout=90)
result['probeExitCode'] = completed.returncode
probe = json.loads((out / 'stdout.json').read_text())
result['probe'] = probe
result['status'] = 'FAIL_REPORT_ADMISSION' if probe['status'] == 'REPORT_ADMISSION_GAP_PROVEN' else probe['status']
result['interpretation'] = 'Synthetic normalized capacity boundary only; not REAL_OS, not native fault or a fixture-layout regression. Historical evidence unchanged.'
assert frozen == [{'path': str(p), 'sha256': digest(p)} for p in inputs]
assert all(digest(Path(x['path'])) == x['sha256'] for x in manifest['inputs'])
save()
print(json.dumps({'status': result['status'], 'probe': probe, 'evidence': str(out)}))
