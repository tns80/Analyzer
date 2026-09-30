"""Assert N6 evidence and save its bounded package acceptance, not final TR completion."""
import hashlib
import json
import subprocess
from pathlib import Path
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parent.parent
out = root / 'artifacts/v0.3/n6-identity-20260930'


def read(p):
    return json.loads(p.read_text(encoding='utf-8'))


gate = read(out / 'pre-attach-gate.json')
assert gate['status'] == 'PASS'
assert read(out / 'identity-real-02/summary.json')['status'] == 'PASS'
cases = ET.parse(out / 'ctest-results.xml').getroot().findall('.//testcase')
assert len(cases) == 10 and all(c.find('failure') is None and c.find('error') is None for c in cases)
real = []
for arch in ('x64', 'x86'):
    folder = out / f'smoke-{arch}'
    oracle = read(folder / 'result.json')
    session = read(folder / 'session/result.json')
    observer = read(folder / 'session/observer.json')
    assert oracle['status'] == session['status'] == 'PASS' and oracle['finalTargetExitCode'] == 0
    assert session['observerCycle'] == 2 and session['sameLeaseBeforeAttach'] and session['sameLeaseAfterDetach']
    assert session['cleanup']['cleanupStatus'] == 'complete' and session['targetAliveAfterDetach']
    identity = session['identity']
    process = next(p for p in observer['runtimeObservation']['processes'] if p['evidenceId'] == identity['processEvidenceId'])
    assert process['cycle'] == 2 and process['pid'] == oracle['ready']['pid']
    assert process['creationTimeTicks'] == oracle['ready']['creationTimeTicks']
    assert process['path'] == oracle['ready']['path'] and process['runtimeArchitecture'] == arch
    assert len(session['events']) == oracle['oracle']['expectedCount'] == 1
    for event in session['events']:
        for name in ('processId', 'pid', 'creationTimeTicks', 'processEvidenceId'):
            assert event[name] == identity[name]
        assert event['processPath'] == identity['path'] and event['architecture'] == arch
    real.append({'case': f'smoke-{arch}', 'status': 'PASS', 'kind': 'REAL_OS + independent fixture oracle'})
    for fault in ('nonce', 'ticks', 'path', 'arch'):
        folder = out / f'handshake-{arch}-{fault}'
        oracle = read(folder / 'result.json')
        session = read(folder / 'session/result.json')
        assert oracle['status'] == 'PASS' and oracle['finalTargetExitCode'] == 0
        assert oracle['backendError']['code'] == 'TARGET_IDENTITY_MISMATCH'
        assert session['modelEventCount'] == 0 and not session['events']
        assert session['cleanup']['cleanupStatus'] == 'complete'
        real.append({'case': f'handshake-{arch}-{fault}', 'status': 'PASS', 'kind': 'REAL_OS + compiled TEST_SEAM + independent fixture oracle'})
mapping = [
    {'TR': 'TR-019', 'N6': 'PASS', 'coverage': 'Current canonical Observer refs, same handle, default 3x250ms, dual arch smoke; four handshake fault seams dual arch; zero facts on rejection'},
    {'TR': 'TR-020', 'N6': 'PASS', 'coverage': 'PID/ticks relabel and newer-parent TEST_SEAM; historical JSON rejected; independent real natural exit invalidates original held lease', 'limit': 'No claim of forcing real OS PID reuse'},
    {'TR': 'TR-021', 'N6': 'PASS', 'coverage': 'Actual V0.1 revision2 baseline/static fields/evidence preserved; wrong full path+PID and changed disk SHA rejected; bridge does not alter runtime facts', 'N9_serializer': 'NOT_RUN'},
    {'TR': 'TR-022', 'N6': 'PASS', 'coverage': 'Same basename/different paths, two instances at same Unicode path, exact path vs explicit PID and ambiguity rejection', 'N9_public_trace_CLI': 'NOT_RUN'},
]
summary = {'package': 'V03-N6', 'status': 'COMPLETE', 'basis': 'V03-S1.2 + N5-AMEND-A/B-20260930',
           'baseline': 'ddf265e7ab287bb0241b0cd783118014e3e15f6f', 'regressionGroups': 10,
           'identityOracleRows': 15, 'realSessions': real, 'acceptanceMapping': mapping,
           'preAttachGateSHA256': hashlib.sha256((out / 'pre-attach-gate.json').read_bytes()).hexdigest(),
           'unchangedNativeRecords': 173, 'legacySystemUcrtLifecycle': 'BLOCKED / historical FAIL preserved',
           'nextPackage': 'V03-N7', 'scope': 'N6 package criteria only; N9 joint TR portions and final V0.3 acceptance not inferred',
           'historicalDiagnostics': ['build.log type comparison compile failure repaired in build-fixed.log',
               'identity-real/summary.json FAIL from wrong expected row count; corrected 15-case rerun identity-real-02 PASS',
               'audit.log / pre-attach-gate-first.json missing archived XML path; actual existing CTest XML copied, audit-fixed PASS']}
(out / 'acceptance.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
binary_copies = [{'path': p.relative_to(root).as_posix(), 'bytes': p.stat().st_size,
                 'sha256': hashlib.sha256(p.read_bytes()).hexdigest(), 'publication': 'hash only; reproducible owned test copy'}
                for p in sorted(out.rglob('*')) if p.is_file() and p.suffix.lower() in ('.exe', '.dll')]
(out / 'binary-copy-hashes.json').write_text(json.dumps({'records': binary_copies}, indent=2) + '\n', encoding='utf-8')
records = []
paths = [p for p in sorted(out.rglob('*')) if p.is_file() and p.suffix.lower() not in ('.exe', '.dll', '.lib', '.obj', '.pdb') and p.name != 'evidence-files.json']
relative = [p.relative_to(root).as_posix() for p in paths]
ignored_result = subprocess.run(['git', 'check-ignore', '-z', '--stdin'], cwd=root,
    input=('\0'.join(relative) + '\0').encode('utf-8'), stdout=subprocess.PIPE, check=False)
assert ignored_result.returncode in (0, 1)
ignored = set(ignored_result.stdout.decode('utf-8').split('\0'))
for p in paths:
        records.append({'path': p.relative_to(root).as_posix(), 'bytes': p.stat().st_size,
                        'sha256': hashlib.sha256(p.read_bytes()).hexdigest(),
                        'publication': 'hash only; reproducible ignored test workspace input' if p.relative_to(root).as_posix() in ignored else 'text evidence'})
(out / 'evidence-files.json').write_text(json.dumps({'records': records}, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'package': 'V03-N6', 'status': 'COMPLETE', 'realSessions': len(real), 'evidenceFiles': len(records)}))
