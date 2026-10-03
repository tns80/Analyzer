"""Current Analyzer CLI tests. New trace calls use failed preflight only."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
build_id, run_id = sys.argv[1:3]
out = root / 'artifacts/v0.3/n9-20261003' / run_id
out.mkdir(parents=True, exist_ok=False)
manifest_path = root / 'artifacts/v0.3/n9-20261003' / build_id / 'result.json'
manifest = json.loads(manifest_path.read_text())
analyzer = root / 'build/v0.3/n9-20261003' / build_id / 'Release/analyzer.exe'
analyzer = Path(manifest['buildDirectory']) / 'Release/analyzer.exe'
old = root / 'build/v0.2-n0-static/analyzer/Release/analyzer.exe'
native = root / 'build/v0.3-n5-20260930/fixtures-x64/Release/native_no_tz.exe'
fixture_manifest_path = Path(manifest['fixtureManifest']['path'])
fixture_manifest = json.loads(fixture_manifest_path.read_text())
native = Path(manifest['buildDirectory']).parent / 'fixtures-x64/Release/native_no_tz.exe'
kernel = ctypes.WinDLL('kernel32', use_last_error=True)
kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
kernel.WaitForSingleObject.restype = wintypes.DWORD
kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
kernel.GetExitCodeProcess.restype = wintypes.BOOL

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

assert manifest['status'] == 'PASS'
assert digest(fixture_manifest_path) == manifest['fixtureManifest']['sha256'], 'Fixture manifest drift'
assert all(digest(Path(row['path'])) == row['sha256'] for row in manifest['inputs']), 'Source drift'
assert digest(analyzer) == next(row['sha256'] for row in manifest['binaries'] if Path(row['path']) == analyzer)
result = {'kind': 'N9_CLI_NO_ATTACH', 'status': 'IN_PROGRESS', 'targetAttach': 'NOT_RUN',
          'binary': {'path': str(analyzer), 'sha256': digest(analyzer)},
          'inputs': [{'path': str(p), 'sha256': digest(p)} for p in (Path(__file__), old, native)],
          'cases': []}

def save():
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')

def run(case, arguments, expected, binary=analyzer, report=True):
    command = [str(binary)] + [str(x) for x in arguments]
    row = {'caseId': case, 'command': command, 'expectedExit': expected, 'status': 'IN_PROGRESS'}
    result['cases'].append(row)
    save()
    with (out / (case + '.stdout')).open('wb') as stdout, (out / (case + '.stderr')).open('wb') as stderr:
        process = subprocess.Popen(command, cwd=root, stdout=stdout, stderr=stderr,
                                   creationflags=subprocess.DETACHED_PROCESS)
        row['pid'] = process.pid
        row['waitResult'] = int(kernel.WaitForSingleObject(process._handle, 30000))
        code = wintypes.DWORD()
        ctypes.set_last_error(0)
        ok = bool(kernel.GetExitCodeProcess(process._handle, ctypes.byref(code)))
        row['exitQuery'] = {'succeeded': ok, 'exitCode': code.value if ok else None,
                            'nativeError': None if ok else ctypes.get_last_error()}
        save()
        assert row['waitResult'] == 0 and ok, 'Owned Analyzer did not exit; no kill performed'
        process.wait()
    stdout = (out / (case + '.stdout')).read_bytes()
    stderr = (out / (case + '.stderr')).read_bytes()
    assert process.returncode == expected, (case, process.returncode, stderr.decode('utf-8'))
    assert not stdout.startswith(b'\xef\xbb\xbf')
    row['actualExit'] = process.returncode
    row['status'] = 'PASS'
    save()
    return json.loads(stdout) if report else (stdout, stderr)

try:
    baseline = run('actual-old-revision2', ['analyze', native, '--json'], 0, binary=old)
    assert baseline['schemaRevision'] == 2
    baseline_path = out / 'actual-revision2.json'
    baseline_path.write_text(json.dumps(baseline, ensure_ascii=False) + '\n', encoding='utf-8')
    current = run('analyze-current', ['analyze', native, '--json'], 0)
    assert current['schemaRevision'] == 3 and current['analyzerVersion'] == '0.3.0'
    assert current['capabilities']['apiTrace'] is True and current['capabilities']['registryTrace'] is False
    assert not any(k in current for k in ('trace', 'traceFindings', 'limitationScopes'))
    for key in ('framework', 'staticAnalysis', 'timezoneSources', 'timezoneSourceEvidence', 'evidence', 'processModel'):
        assert current[key] == baseline[key], 'Old static fact/score drift: ' + key
    observation = run('observe-current-self', ['observe', '--pid', os.getpid(), '--cycles', 1, '--interval-ms', 0, '--json'], 0)
    assert observation['schemaRevision'] == 3 and observation['runtimeObservation']['status'] == 'complete'
    assert not any(k in observation for k in ('trace', 'traceFindings', 'limitationScopes'))
    assert all(e['source'] in ('static', 'runtime') for e in observation['evidence'])
    bad_pid = run('trace-invalid-pid', ['trace', '--pid', '4294967295', '--json', '--verbose'], 8)
    assert bad_pid['schemaRevision'] == 4 and bad_pid['trace']['status'] == 'failed'
    assert bad_pid['trace']['sessionId'] is None and bad_pid['trace']['events'] == [] and bad_pid['trace']['bindings'] == []
    assert b'trace-ready ' not in (out / 'trace-invalid-pid.stderr').read_bytes()
    merged = run('trace-baseline-invalid-pid', ['trace', '--baseline', baseline_path, '--pid', '4294967295', '--json'], 8)
    assert merged['staticBaseline'] == baseline and merged['analysis']['status'] == 'partial'
    for key in ('framework', 'staticAnalysis', 'timezoneSources', 'timezoneSourceEvidence', 'evidence'):
        assert merged[key] == baseline[key], 'Baseline facts overwritten: ' + key
    assert merged['trace']['selection']['rootProcessId'] is None and not merged['trace']['events']
    for revision, prior in ((3, current), (4, bad_pid)):
        path = out / ('rejected-revision' + str(revision) + '.json')
        path.write_text(json.dumps(prior, ensure_ascii=False), encoding='utf-8')
        rejected = run('trace-reject-revision' + str(revision), ['trace', '--baseline', path, '--pid', '4294967295', '--json'], 3)
        assert any(d['code'] == 'BASELINE_INVALID' for d in rejected['diagnostics'])
        observed = run('observe-reject-revision' + str(revision), ['observe', '--baseline', path, '--pid', '4294967295', '--json'], 3)
        assert observed['schemaRevision'] == 3
    for key in ('--script', '--address', '--backend', '--profile', '--registry', '--spawn', '--launch', '--timezone', '--cycles', '--interval-ms'):
        stdout, stderr = run('forbidden-' + key[2:], ['trace', '--pid', '4294967295', key, '1', '--json'], 2, report=False)
        assert not stdout and b'ARGUMENT' in stderr
    for case, args in [('duplicate', ['--pid', '1', '--pid', '2']), ('duration', ['--pid', '1', '--duration-ms', '30001']), ('event-limit', ['--pid', '1', '--max-events', '0']), ('mutual', ['--exe', native, '--baseline', baseline_path])]:
        stdout, _ = run(case, ['trace'] + args + ['--json'], 2, report=False)
        assert not stdout
    exported = out / 'new-output.json'
    export = run('trace-export', ['trace', '--pid', '4294967295', '--json', '--output', exported], 8)
    assert exported.read_bytes() == (out / 'trace-export.stdout').read_bytes()
    frozen_hash = digest(exported)
    stdout, _ = run('trace-refuse-overwrite', ['trace', '--pid', '4294967295', '--json', '--output', exported], 6, report=False)
    assert not stdout and digest(exported) == frozen_hash
    absent = out / 'absent.exe'
    run('trace-input-open-error', ['trace', '--exe', absent, '--json'], 3)
    invalid = out / 'invalid.exe'
    invalid.write_bytes(b'not-a-PE')
    run('trace-input-pe-error', ['trace', '--exe', invalid, '--json'], 4)
    unicode_exe = out / '中文目录' / '固定.exe'
    unicode_exe.parent.mkdir()
    shutil.copyfile(native, unicode_exe)
    unicode_report = run('trace-unicode-mismatch', ['trace', '--exe', unicode_exe, '--pid', os.getpid(), '--json'], 8)
    assert unicode_report['application']['path'] == str(unicode_exe) and unicode_report['trace']['sessionId'] is None
    assert any(d['code'] == 'TARGET_IDENTITY_MISMATCH' for d in unicode_report['diagnostics'])
    result['status'] = 'PASS'
except Exception as error:
    result['status'] = 'FAIL'
    result['error'] = repr(error)
finally:
    save()
print(json.dumps({'status': result['status'], 'cases': len(result['cases']), 'evidence': str(out)}))
sys.exit(0 if result['status'] == 'PASS' else 1)
