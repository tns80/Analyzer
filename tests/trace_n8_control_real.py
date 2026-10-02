"""Fixed N8 owned-fixture controls. Same product coordinator/worker; no fake facts."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
from trace_n8_fixture import HeldFixture
from trace_timezone_matrix import gate, sha

parser = argparse.ArgumentParser()
parser.add_argument('controller', type=Path)
parser.add_argument('build', type=Path)
parser.add_argument('evidence', type=Path)
parser.add_argument('output', type=Path)
parser.add_argument('--arch', choices=['x64', 'x86'], required=True)
parser.add_argument('--case', choices=['cancel-preparing', 'cancel-recording', 'small-max-events', 'backend-missing'], required=True)
args = parser.parse_args()
g = json.loads((args.evidence / 'pre-attach-gate.json').read_text()); assert g['completeness'] == 'COMPLETE'
gate_hash = gate(args.evidence.resolve())
assert any(Path(item['path']) == args.controller.resolve() and item['sha256'] == sha(args.controller) for item in g['inputs'])
out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
fixture_binary = args.build / ('timezone-' + args.arch) / 'Release/trace_timezone_fixture.exe'
worker = args.build / 'worker/analyzer-trace-worker.exe'
result = {'kind': 'N8_FIXED_CONTROL_REAL_OS', 'status': 'FAIL', 'case': args.case,
          'architecture': args.arch, 'gateSHA256': gate_hash, 'controllerSHA256': sha(args.controller),
          'oracleSHA256': sha(Path(__file__)), 'fixtureSHA256': sha(fixture_binary), 'workerSHA256': sha(worker)}
fixture = driver = None; milestones = []; messages = queue.Queue()
try:
    fixture = HeldFixture(fixture_binary.resolve(), out / 'oracle.jsonl'); ready = fixture.next(); result['ready'] = ready
    assert ready['kind'] == 'ready' and ready['pointerWidth'] == (8 if args.arch == 'x64' else 4)
    fixture.command('h'); before = fixture.next(); assert before['kind'] == 'heartbeat'
    with (out / 'host.stderr.log').open('wb') as stderr, (out / 'host.stdout.jsonl').open('w', encoding='utf-8') as stdout:
        driver = subprocess.Popen([str(args.controller.resolve()), str(ready['pid']), 'root', str(worker.resolve()), str(out / 'session'), args.case],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, text=True, encoding='utf-8', creationflags=subprocess.CREATE_NO_WINDOW)
        def read():
            for line in driver.stdout:
                stdout.write(line); stdout.flush(); messages.put(json.loads(line))
            messages.put({'kind': 'EOF'})
        threading.Thread(target=read, daemon=True).start()
        def until(kind):
            while True:
                row = messages.get(timeout=15); milestones.append(row)
                assert row['kind'] != 'EOF', 'controller ended before ' + kind
                if row['kind'] == kind: return row
        def control(text):
            driver.stdin.write(text + '\n'); driver.stdin.flush()
        until('frozen'); control('prepare')
        if args.case == 'cancel-preparing':
            until('attempted'); control('cancel')
        elif args.case != 'backend-missing':
            until('prepared'); control('record'); until('recording')
            count = 1000 if args.case == 'small-max-events' else 1
            fixture.command(f'call GetLocalTime {count} 1 null'); calls = []
            while True:
                row = fixture.next()
                if row['kind'] == 'complete':
                    assert row['actualCalls'] == count == len(calls); break
                assert row['kind'] == 'call' and row['clockBoundsValid']; calls.append(row)
            result['independentCalls'] = len(calls)
            if args.case == 'cancel-recording':
                until('event'); control('cancel')
        until('terminal' if args.case == 'backend-missing' else 'detached')
        result['controllerExitCode'] = driver.wait(timeout=5)
    snapshot = json.loads((out / 'session/result.json').read_text()); result['snapshotPath'] = str(out / 'session/result.json')
    observed = json.loads((out / 'session/observer.json').read_text()); assert observed['runtimeObservation']['processes'] and observed['evidence']
    if args.case == 'backend-missing':
        assert result['controllerExitCode'] == 1 and snapshot['error'].startswith('BACKEND_UNAVAILABLE:')
        assert not (out / 'session/wire.jsonl').exists() and not snapshot.get('events')
    else:
        assert result['controllerExitCode'] == 0 and snapshot['snapshotIsFinal']
        assert snapshot['cleanup']['cleanupStatus'] == 'complete' and snapshot['workerExitCode'] == 0
        assert all(row['alive'] for row in snapshot['survival'])
        assert len(snapshot['targets']) == 1 and not snapshot['excluded']
        target = snapshot['targets'][0]; assert target['pid'] == ready['pid'] and target['creationTimeTicks'] == ready['creationTimeTicks']
        if args.case == 'cancel-preparing':
            assert snapshot['traceStatus'] == 'failed' and target['status'] == 'failed' and not snapshot['events'] and not snapshot['bindings']
            assert 'TRACE_CANCELLED' in target['reasonCodes']
        else:
            assert snapshot['traceStatus'] == 'partial' and target['status'] == 'partial'
            direct = [event for event in snapshot['events'] if 'GetLocalTime' in event['apiCandidates']]
            assert len(direct) == (4 if args.case == 'small-max-events' else 1)
            assert sum(row['count'] for row in snapshot['aggregates']) == len(snapshot['events'])
            reasons = {row['code'] for row in snapshot['diagnostics']} | set(target['reasonCodes'])
            assert ('TRACE_BUDGET_EXCEEDED' if args.case == 'small-max-events' else 'TRACE_CANCELLED') in reasons
            if args.case == 'small-max-events':
                assert any(row['lossUnknown'] or (row['droppedKnown'] or 0) > 0 for row in snapshot['losses'])
        result['traceStatus'] = snapshot['traceStatus']; result['cleanup'] = snapshot['cleanup']
    fixture.command('h'); after = fixture.next(); assert after['kind'] == 'heartbeat'
    fixture.command('call GetLocalTime 1 1 null'); assert fixture.next()['clockBoundsValid'] and fixture.next()['actualCalls'] == 1
    result['status'] = 'PASS'
except Exception as error:
    result['error'] = repr(error)
finally:
    if driver is not None and driver.poll() is None:
        driver.stdin.close()
        try: driver.wait(timeout=15)
        except subprocess.TimeoutExpired: result.update(status='FAIL', controllerStillActive=True)
    if fixture is not None:
        try:
            result['targetExitCode'] = fixture.finish()
            result['heldExit'] = fixture.exit_record
            assert fixture.exit_record['creationTimeTicks'] == result['ready']['creationTimeTicks'] and fixture.exit_record['finalOwnedTargetState'] == 'EXIT_ZERO'
        except Exception as error: result.update(status='FAIL', teardownError=repr(error))
    (out / 'milestones.json').write_text(json.dumps(milestones, indent=2) + '\n', encoding='utf-8')
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'status': result['status'], 'case': args.case, 'architecture': args.arch, 'error': result.get('error')}))
raise SystemExit(0 if result['status'] == 'PASS' else 1)
