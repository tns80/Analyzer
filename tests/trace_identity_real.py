"""N6 independent owned-process identity/path/baseline oracle. No attach or target kill."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import time


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    for name in ('host', 'static', 'fixtures64', 'fixtures86', 'output'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    owned, results = [], []

    def fixture(name, source, duration=18000):
        folder = out / name
        folder.mkdir(exist_ok=True)
        for n in ('runtime_fixture.exe', 'Qt6Core.dll'):
            if not (folder / n).exists():
                shutil.copy2(source / n, folder / n)
        exe = folder / 'runtime_fixture.exe'
        process = subprocess.Popen([str(exe), '--duration', str(duration), '--log', str(folder)],
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        owned.append(process)
        ready = folder / f'{process.pid}.ready'
        deadline = time.monotonic() + 5
        while not ready.exists():
            if process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('owned fixture not ready')
            time.sleep(.02)
        pid, ticks = ready.read_text(encoding='utf-8').split()
        assert int(pid) == process.pid
        return process, exe, ticks

    def run(name, process, mode, path='', expected='PASS', code=None):
        report = out / f'{name}.json'
        with (out / f'{name}.log').open('wb') as log:
            completed = subprocess.run([str(args.host.resolve()), str(process.pid if process else 0), mode,
                                        str(path), str(report), 'reject' if expected == 'REJECTED' else 'accept'],
                                       stdout=log, stderr=subprocess.STDOUT, timeout=15)
        data = json.loads(report.read_text(encoding='utf-8'))
        assert completed.returncode == 0 and data['status'] == expected, (name, data.get('error'))
        assert data['attach'] == 'NOT_RUN' and 'trace' not in data['observer']
        if code:
            assert code in [d['code'] for d in data['observer']['diagnostics']], (name, code)
        results.append({'case': name, 'status': 'PASS', 'kind': 'REAL_OS_OBSERVER_WITH_INDEPENDENT_FIXTURE_ORACLE'})
        return data

    try:
        x64 = fixture('同名 树 x64', args.fixtures64.resolve())
        x86 = fixture('同名 x86', args.fixtures86.resolve())
        twin = fixture('同名 树 x64', args.fixtures64.resolve())
        for arch, item in [('x64', x64), ('x86', x86)]:
            p, exe, ticks = item
            r = run(f'pid-{arch}', p, 'pid')
            assert r['target']['pid'] == p.pid and r['target']['creationTimeTicks'] == ticks
            assert r['target']['path'].casefold() == str(exe).casefold() and r['target']['cycle'] == 2
            fact = next(e for e in r['observer']['evidence'] if e['id'] == r['target']['processEvidenceId'])
            assert fact['kind'] == 'process_presence' and fact['value']['runtimeArchitecture'] == arch
        p, exe, ticks = x86
        selected = run('exact-unicode-path', None, 'exe', exe)
        assert selected['target']['pid'] == p.pid
        run('same-path-ambiguous', None, 'exe', x64[1], 'REJECTED', 'AMBIGUOUS_TARGET')
        picked = run('same-path-explicit-pid', twin[0], 'exe', twin[1])
        assert picked['target']['pid'] == twin[0].pid
        run('same-basename-wrong-path', p, 'exe', x64[1], 'REJECTED', 'TARGET_IDENTITY_MISMATCH')
        baseline = out / 'v01-baseline.json'
        with baseline.open('wb') as log:
            completed = subprocess.run([str(args.static.resolve()), 'analyze', str(exe), '--json'], stdout=log, timeout=15)
        assert completed.returncode == 0
        original = json.loads(baseline.read_text(encoding='utf-8'))
        assert original['schemaRevision'] == 2
        merged = run('v01-baseline-merge', p, 'baseline', baseline)
        assert merged['observer']['staticBaseline'] == original
        assert [e for e in merged['observer']['evidence'] if e['source'] == 'static'] == original['evidence']
        for key in ('framework', 'staticAnalysis', 'timezoneSources', 'timezoneSourceEvidence', 'processModel', 'recommendedAdapters'):
            assert merged['observer'][key] == original[key]
        # Same bytes/hash, independent path and PID mismatch: path is not inferred from basename/hash.
        copy = out / 'copy'
        copy.mkdir()
        copied = copy / exe.name
        shutil.copy2(exe, copied)
        wrong = dict(original)
        wrong['application'] = dict(original['application'], path=str(copied))
        wrong_path = out / 'wrong-baseline-path.json'
        wrong_path.write_text(json.dumps(wrong, ensure_ascii=False), encoding='utf-8')
        run('baseline-path-pid-mismatch', p, 'baseline', wrong_path, 'REJECTED', 'TARGET_IDENTITY_MISMATCH')
        with copied.open('ab') as f:
            f.write(b'independent-disk-change')
        run('baseline-disk-sha-mismatch', p, 'baseline', wrong_path, 'REJECTED', 'BASELINE_IDENTITY_MISMATCH')
        historical = out / 'pid-x86.json'
        old_json = out / 'old-runtime-report.json'
        old_json.write_text(json.dumps(json.loads(historical.read_text(encoding='utf-8'))['observer']), encoding='utf-8')
        run('old-json-not-baseline', p, 'baseline', old_json, 'REJECTED', 'BASELINE_INVALID')
        short = fixture('natural exit', args.fixtures64.resolve(), 1600)
        exited = run('retained-lease-real-exit', short[0], 'exit')
        assert exited['exitRejection'] == 'PROCESS_EXITED'
    finally:
        for p in owned:
            code = p.wait(timeout=25)
            results.append({'case': f'natural-exit-{p.pid}', 'status': 'PASS' if code == 0 else 'FAIL', 'exitCode': code})
        inputs = [args.host.resolve(), args.static.resolve(), Path(__file__).resolve()]
        for folder in (args.fixtures64.resolve(), args.fixtures86.resolve()):
            inputs.extend(folder / n for n in ('runtime_fixture.exe', 'Qt6Core.dll'))
        (out / 'summary.json').write_text(json.dumps({'status': 'PASS' if len(results) == 15 and all(r['status'] == 'PASS' for r in results) else 'FAIL',
            'results': results, 'inputs': [{'path': str(p), 'sha256': sha(p)} for p in inputs]}, indent=2) + '\n', encoding='utf-8')
    print('N6 identity oracle', len(results), 'cases')
    assert json.loads((out / 'summary.json').read_text(encoding='utf-8'))['status'] == 'PASS'


if __name__ == '__main__':
    main()
