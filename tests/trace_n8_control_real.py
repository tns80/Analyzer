"""Fixed N8 owned-fixture controls. Product coordinator/worker; independent oracle."""
import argparse
import json
from pathlib import Path
import subprocess
import time
from trace_n8_fixture import HeldFixture
from trace_n8_oracle_io import ReaderCapture, held_process_fact, localtime_workload
from trace_teardown_evidence import error_fact
from trace_timezone_matrix import gate, sha

SMALL_MAX_COMMANDS = ('call GetLocalTime 7 4 null',)


def finalize(result, out, fixture, driver, capture, milestones):
    """Separate outcomes; assertion/teardown cannot suppress final evidence."""
    result['controllerTeardown'] = {'status': 'NOT_RUN'}
    result['fixtureTeardown'] = {'status': 'NOT_RUN'}
    try:
        if driver is not None:
            try:
                if driver.poll() is None:
                    driver.stdin.close()
                    driver.wait(timeout=15)  # Owned controller observation, not a product timeout.
                result['controllerTeardown'] = {'status': 'PASS'}
            except Exception as error:
                result['controllerTeardown'] = {'status': 'FAIL', 'error': error_fact(error)}
            finally:
                result['controllerOSExit'] = held_process_fact(driver)
        if capture is not None:
            try: result['readers'] = capture.finish()
            except Exception as error: result['readers'] = {'status': 'FAIL', 'error': error_fact(error)}
        if fixture is not None:
            try:
                result['targetExitCode'] = fixture.finish()
                result['fixtureTeardown'] = {'status': 'PASS'}
            except Exception as error:
                result['fixtureTeardown'] = {'status': 'FAIL', 'error': error_fact(error)}
            finally:
                result['heldExit'] = fixture.exit_record
                result['fixtureCommands'] = fixture.commands
                result['fixtureUnpromptedReplies'] = fixture.unprompted
                result['fixtureReaders'] = fixture.exit_record.get('readers')
                result['finalOwnedTargetState'] = fixture.exit_record['finalOwnedTargetState']
        failed = any(result[key]['status'] == 'FAIL' for key in ('controllerTeardown', 'fixtureTeardown'))
        failed |= result.get('readers', {}).get('status') == 'FAIL'
        failed |= driver is not None and result['controllerOSExit']['state'] not in ('EXIT_ZERO', 'EXIT_NONZERO')
        if failed: result['status'] = 'FAIL'
    finally:
        (out / 'milestones.json').write_text(json.dumps(milestones, indent=2) + '\n', encoding='utf-8')
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return result


def validate_retained(snapshot, ready):
    events = snapshot['events']; ids = {e['eventId'] for e in events}
    assert len(ids) == len(events), 'unique retained events'
    assert sum(a['count'] for a in snapshot['aggregates']) == len(events)
    assert {i for a in snapshot['aggregates'] for i in a['eventIds']} == ids
    bindings = {b['bindingId']: b for b in snapshot['bindings']}
    assert len(bindings) == len(snapshot['bindings']) <= 64
    for e in events:
        b = bindings[e['bindingId']]
        assert e['pid'] == ready['pid'] and e['creationTimeTicks'] == ready['creationTimeTicks']
        assert e['processId'] == b['processId'] and e['processEvidenceId'] == b['processEvidenceId']
        assert e['provenance']['bindingId'] == b['bindingId'] and e['provenance']['processEvidenceId'] == b['processEvidenceId']
        assert (e['callerStatus'] == 'matched' and e['callerModule'] is not None) or (e['callerStatus'] == 'unknown' and e['callerReason'] is not None)
        assert b['terminal'] and len(b['windows']) == 1 and b['windows'][0]['activeUntil'] is not None
        assert len(json.dumps(e, ensure_ascii=False, separators=(',', ':')).encode('utf-8')) <= 16 * 1024
    assert len(json.dumps(events, ensure_ascii=False, separators=(',', ':')).encode('utf-8')) <= 16 * 1024 * 1024


def run(args):
    g = json.loads((args.evidence / 'pre-attach-gate.json').read_text()); assert g['completeness'] == 'COMPLETE'
    gate_hash = gate(args.evidence.resolve())
    assert any(Path(i['path']) == args.controller.resolve() and i['sha256'] == sha(args.controller) for i in g['inputs'])
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    fixture_binary = args.build / ('timezone-' + args.arch) / 'Release/trace_timezone_fixture.exe'
    worker = args.build / 'worker/analyzer-trace-worker.exe'
    result = {'kind': 'N8_FIXED_CONTROL_REAL_OS', 'status': 'FAIL', 'case': args.case,
              'architecture': args.arch, 'gateSHA256': gate_hash, 'controllerSHA256': sha(args.controller),
              'oracleSHA256': sha(Path(__file__)), 'fixtureSHA256': sha(fixture_binary), 'workerSHA256': sha(worker),
              'primary': {'status': 'NOT_RUN'}, 'requestedMaxEvents': 4 if args.case == 'small-max-events' else 20000}
    fixture = driver = capture = None; milestones = []
    try:
        fixture = HeldFixture(fixture_binary.resolve(), out / 'oracle.jsonl'); ready = fixture.next(); result['ready'] = ready
        assert ready['kind'] == 'ready' and ready['pointerWidth'] == (8 if args.arch == 'x64' else 4)
        fixture.command('h'); before = fixture.next(); assert before['kind'] == 'heartbeat'
        result['heartbeatBefore'] = before
        driver = subprocess.Popen([str(args.controller.resolve()), str(ready['pid']), 'root', str(worker.resolve()), str(out / 'session'), args.case],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, encoding='utf-8', creationflags=subprocess.CREATE_NO_WINDOW)
        capture = ReaderCapture(driver, out)
        def until(kind):
            while True:
                row = capture.messages.get(timeout=15); milestones.append(row)
                assert row['kind'] not in ('EOF', 'READER_FAILURE'), 'controller ended/read failed before ' + kind
                if row['kind'] == kind: return row
        def control(text):
            command = {'command': text, 'requestedAtNs': time.monotonic_ns(), 'sent': False}
            result.setdefault('controllerCommands', []).append(command)
            driver.stdin.write(text + '\n'); driver.stdin.flush(); command.update(sent=True, sentAtNs=time.monotonic_ns())
        until('frozen'); control('prepare')
        if args.case == 'cancel-preparing':
            until('attempted'); control('cancel')
        elif args.case != 'backend-missing':
            until('prepared'); control('record'); until('recording')
            commands = SMALL_MAX_COMMANDS if args.case == 'small-max-events' else ('call GetLocalTime 1 1 null',)
            result['workload'] = localtime_workload(fixture, commands)
            result['independentCalls'] = result['workload']['actualCalls']
            if args.case == 'cancel-recording': until('event'); control('cancel')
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
                validate_retained(snapshot, ready)
                direct = [e for e in snapshot['events'] if 'GetLocalTime' in e['apiCandidates'] and e['callerModule'] == 'trace_timezone_fixture.exe']
                reasons = {r['code'] for r in snapshot['diagnostics']} | set(target['reasonCodes'])
                assert ('TRACE_BUDGET_EXCEEDED' if args.case == 'small-max-events' else 'TRACE_CANCELLED') in reasons
                if args.case == 'small-max-events':
                    # Independent clock validation invokes another profile API.
                    # maxEvents applies to all entries, not only GetLocalTime.
                    assert result['independentCalls'] > 4 and len(snapshot['events']) == 4 and 0 < len(direct) <= 4
                    assert any(r['lossUnknown'] or (r['droppedKnown'] or 0) > 0 for r in snapshot['losses'])
                    result['retainedEvents'] = len(snapshot['events']); result['retainedGetLocalTime'] = len(direct)
                    result['losses'] = snapshot['losses']
                    wire = [json.loads(line) for line in (out / 'session/wire.jsonl').read_text().splitlines()]
                    batches = [r['frame'] for r in wire if r['direction'] == 'worker-host' and r['frame']['opcode'] == 'eventBatch']
                    admissions = [r['frame']['body']['accepted'] for r in wire if r['direction'] == 'host-worker' and r['frame']['opcode'] == 'ack' and 'accepted' in r['frame']['body']]
                    assert len(admissions) == len(batches)
                    retained = {(e['bindingId'], e['sequence']) for e in snapshot['events']}
                    assert {(e['bindingId'], e['sequence']) for a in admissions for e in a} == retained
                    assert sum(len(a) for a in admissions) == 4
                    result['acceptedPrefixAndNoNewFactsAfterCap'] = 'PASS'
                else: assert len(direct) == 1
            result['traceStatus'] = snapshot['traceStatus']; result['cleanup'] = snapshot['cleanup']
        fixture.command('h'); after = fixture.next(); assert after['kind'] == 'heartbeat'; result['heartbeatAfter'] = after
        result['afterDetachWorkload'] = localtime_workload(fixture, ('call GetLocalTime 1 1 null',))
        result['primary'] = {'status': 'PASS'}; result['status'] = 'PASS'
    except Exception as error:
        result['primary'] = {'status': 'FAIL', 'error': error_fact(error)}; result['error'] = repr(error)
    finally:
        finalize(result, out, fixture, driver, capture, milestones)
    print(json.dumps({'status': result['status'], 'case': args.case, 'architecture': args.arch, 'error': result.get('error')}))
    return 0 if result['status'] == 'PASS' else 1


def main():
    parser = argparse.ArgumentParser()
    for name in ('controller', 'build', 'evidence', 'output'): parser.add_argument(name, type=Path)
    parser.add_argument('--arch', choices=['x64', 'x86'], required=True)
    parser.add_argument('--case', choices=['cancel-preparing', 'cancel-recording', 'small-max-events', 'backend-missing'], required=True)
    return run(parser.parse_args())


if __name__ == '__main__': raise SystemExit(main())

