"""Fixed no-target closure supplement; never authorizes target attach."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

p = argparse.ArgumentParser()
p.add_argument('output', type=Path)
a = p.parse_args()
root = Path(__file__).resolve().parent.parent
out = a.output.resolve()
assert out.is_relative_to(root / 'artifacts/v0.3/n8-20261001') and not out.exists()
build = root / 'build/v0.3/n8-20261001' / out.name
build.mkdir(parents=True, exist_ok=False)
out.mkdir(parents=True)
worker_path = root / 'artifacts/v0.3/n8-20261001/worker-default-08/worker-build.json'
worker = json.loads(worker_path.read_text())
env = dict(os.environ)
env.update({k: v for k, v in worker['environment'].items() if v is not None})

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

inputs = [Path(__file__), worker_path]
frozen_inputs = []
record = {'kind': 'N8_CURRENT_NO_TARGET_CLOSURE', 'status': 'FAIL', 'targetAttach': 'NOT_RUN',
          'productModified': False, 'nativeModified': False, 'builds': [], 'tests': [],
          'historicalPreparationRoot': 'UNKNOWN', 'N8': 'NOT_COMPLETE'}

def run(command, log, timeout=120):
    with log.open('wb') as f:
        return subprocess.run(command, cwd=build, env=env, stdout=f, stderr=subprocess.STDOUT, timeout=timeout).returncode

def compile_native(name, source, access=False):
    binary = build / (name + '.exe')
    cmd = [str(source) if Path(x).name == 'trace_worker.cpp' else
           '/Fe:' + str(binary) if x.startswith('/Fe:') else
           '/Fo:' + str(build / (name + '.obj')) if x.startswith('/Fo:') else
           '/MAP:' + str(build / (name + '.map')) if x.startswith('/MAP:') else x
           for x in worker['command']]
    cmd[1:1] = ['/I' + str(build), '/I' + str(root / 'src')]
    if not access:
        cmd.insert(1, '/DANALYZER_N8_RAW_PIPE_PROOF')
    code = run(cmd, out / (name + '-build.log'))
    row = {'name': name, 'command': cmd, 'exitCode': code}
    record['builds'].append(row)
    assert code == 0, name + ' compile'
    row['binary'] = {'path': str(binary), 'sha256': sha(binary)}
    return binary

def compile_core(name, source):
    binary = build / (name + '.exe')
    lib = root / 'build/v0.3-n5-20260930/analyzer/Release/analyzer_test_core.lib'
    inputs.append(lib)
    cmd = [worker['command'][0], '/nologo', '/std:c++20', '/O2', '/MD', '/EHsc', '/utf-8', '/W4',
           '/DNOMINMAX', '/DWIN32_LEAN_AND_MEAN', '/DUNICODE', '/D_UNICODE', '/DANALYZER_TESTING',
           '/I' + str(root / 'src'), '/I' + str(root / 'third_party'), str(source),
           '/Fe:' + str(binary), '/Fo:' + str(build / (name + '.obj')), '/link', str(lib),
           'bcrypt.lib', 'version.lib', 'psapi.lib', '/DYNAMICBASE', '/NXCOMPAT']
    if name == 'closure-model':
        cmd[1:1] = ['/DANALYZER_TRACE_EXPECTED_WORKER_HASH="' + worker['binary']['sha256'] + '"',
                    '/DANALYZER_N8_CLOSURE_EVIDENCE="' + (out / 'producer').as_posix() + '"']
    code = run(cmd, out / (name + '-build.log'))
    row = {'name': name, 'command': cmd, 'exitCode': code}
    record['builds'].append(row)
    assert code == 0, name + ' compile'
    row['binary'] = {'path': str(binary), 'sha256': sha(binary)}
    return binary

try:
    for r in worker['inputs']:
        path = Path(r['path'])
        assert sha(path) == r['sha256'], str(path)
        inputs.append(path)
    files = ['trace_n8_closure_tests.cpp', 'trace_tests.cpp', 'trace_n8_callback_tests.cpp',
             'trace_n8_budget_probe.cpp', 'trace_n8_budget_host.cpp']
    inputs.extend(root / 'tests' / x for x in files)
    inputs.extend(sorted((root / 'src').glob('*.h')))
    # One exact visibility-only transform. It neither copies nor changes the
    # callback/queue/poll/cleanup implementation. Default builds never include it.
    original = (root / 'src/trace_worker_bringup.h').read_bytes()
    anchor = b'private:\r\n    enum class State'
    if anchor not in original:
        anchor = b'private:\n    enum class State'
    assert original.count(anchor) == 1
    access = original.replace(anchor, anchor.replace(b'private:', b'public:'), 1)
    generated = build / 'trace_worker_bringup_test_access.h'
    generated.write_bytes(access)
    inputs.append(generated)
    record['testAccess'] = {'path': str(generated), 'originalSHA256': hashlib.sha256(original).hexdigest(),
                            'generatedSHA256': sha(generated), 'onlyChange': 'one private: -> public: at fixed State anchor',
                            'defaultIncluded': False}
    inputs.append(root / 'build/v0.3-n5-20260930/analyzer/Release/analyzer_test_core.lib')
    frozen_inputs = [{'path': str(path), 'sha256': sha(path)} for path in dict.fromkeys(inputs)]
    core = compile_core('closure-model', root / 'tests/trace_n8_closure_tests.cpp')
    native = compile_native('closure-callback', root / 'tests/trace_n8_callback_tests.cpp', True)
    probe = compile_native('closure-budget-probe', root / 'tests/trace_n8_budget_probe.cpp')
    host = compile_core('closure-budget-host', root / 'tests/trace_n8_budget_host.cpp')
    for name, cmd in [('model', [str(core), '--test-case=N8 closure*']),
                      ('callback', [str(native)]),
                      ('budget', [str(host), str(probe), str(out / 'budget')])]:
        code = run(cmd, out / (name + '-test.log'), 45)
        record['tests'].append({'name': name, 'command': cmd, 'exitCode': code})
        assert code == 0, name + ' focused'
    budget = json.loads((out / 'budget/result.json').read_text())
    assert budget['status'] == 'PASS' and budget['targetAttach'] == 'NOT_RUN'
    wire = [json.loads(x) for x in (out / 'budget/wire.jsonl').read_text().splitlines()]
    incoming = [x['frame'] for x in wire if x['direction'] == 'worker-host']
    outgoing = [x['frame'] for x in wire if x['direction'] == 'host-worker']
    assert [x['batchSequence'] for x in incoming] == list(range(1, len(incoming) + 1))
    assert [x['batchSequence'] for x in outgoing] == list(range(1, len(outgoing) + 1))
    assert [x['body']['sequence'] for x in outgoing if x['opcode'] == 'ack'] == [x['batchSequence'] for x in incoming]
    assert all(len(x['body']) == 1 for x in outgoing if x['opcode'] == 'ack')
    assert all(sha(r['path']) == r['sha256'] for r in frozen_inputs), 'source drift during build/test'
    record['status'] = 'PASS'
finally:
    record['inputs'] = frozen_inputs or [{'path': str(path), 'sha256': sha(path)} for path in dict.fromkeys(inputs)]
    (out / 'manifest.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'status': record['status'], 'targetAttach': 'NOT_RUN', 'tests': record['tests']}))
