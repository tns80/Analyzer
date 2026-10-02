"""Build only the fixed TEST_ONLY N8 host controller, not worker/native assets."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument('output', type=Path)
parser.add_argument('evidence', type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent
output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
evidence = args.evidence.resolve(); evidence.mkdir(parents=True, exist_ok=False)
worker_path = root / 'artifacts/v0.3/n8-20261001/worker-default-08/worker-build.json'
worker = json.loads(worker_path.read_text())
pins_path = root / 'third_party/frida-policy/build-toolchain.json'
pins = json.loads(pins_path.read_text(encoding='utf-8-sig'))
compiler = Path(pins['MsvcDirectory']) / 'bin/Hostx64/x64/cl.exe'
core = root / 'build/v0.3-n5-20260930/analyzer/Release/analyzer_test_core.lib'
source = root / 'tests/trace_n8_controller.cpp'
binary = output / 'trace-n8-controller.exe'
command = [str(compiler), '/nologo', '/std:c++20', '/O2', '/MD', '/EHsc', '/utf-8', '/W4',
           '/permissive-', '/Zc:__cplusplus', '/DNDEBUG', '/DANALYZER_TESTING', '/DUNICODE', '/D_UNICODE',
           '/DNOMINMAX', '/DWIN32_LEAN_AND_MEAN', '/DANALYZER_TRACE_EXPECTED_WORKER_HASH="' + worker['binary']['sha256'] + '"',
           '/I' + str(root / 'src'), '/I' + str(root / 'third_party'), str(source), '/Fe:' + str(binary),
           '/Fo:' + str(output / 'controller.obj'), '/link', str(core), 'bcrypt.lib', 'version.lib', 'psapi.lib',
           '/DYNAMICBASE', '/NXCOMPAT', '/MAP:' + str(output / 'controller.map')]
environment = dict(os.environ)
environment.update({key: value for key, value in worker['environment'].items() if value is not None})
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
assert sha(worker['binary']['path']) == worker['binary']['sha256']
record = {'kind': 'N8_FIXED_TEST_ONLY_HOST_BUILD', 'command': command,
          'defaultWorkerSHA256': worker['binary']['sha256'],
          'inputs': [{'path': str(path), 'sha256': sha(path)} for path in
                     [source, core, compiler, pins_path, worker_path, Path(__file__), root / 'third_party/nlohmann/json.hpp']
                     + sorted((root / 'src').glob('*.h'))], 'nativeModified': False, 'productModified': False}
with (evidence / 'build.log').open('wb') as stream:
    code = subprocess.run(command, cwd=output, env=environment, stdout=stream, stderr=subprocess.STDOUT).returncode
record['exitCode'] = code
if code == 0:
    record['binary'] = {'path': str(binary), 'sha256': sha(binary)}
    with (evidence / 'focused.log').open('wb') as stream:
        code = subprocess.run([str(binary), '--self-test'], stdout=stream, stderr=subprocess.STDOUT, timeout=15).returncode
    record['focusedExitCode'] = code
(evidence / 'build-manifest.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'buildExit': record['exitCode'], 'focusedExit': record.get('focusedExitCode')}))
raise SystemExit(code)
