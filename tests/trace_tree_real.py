"""N7 REAL_OS driver with independent expected C, fixed calls and owned exit oracle."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
import traceback
from trace_tree_oracle import Tree
from trace_n7_partition_oracle import validate_partition
from trace_n7_observation import ObservationWatchdog
from trace_teardown_evidence import persist_final_result, error_fact


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    for name in ('host', 'worker', 'fixture', 'gate', 'output'):
        parser.add_argument(name, type=Path)
    parser.add_argument('mode', choices=('root', 'tree', 'late', 'pre-exit', 'attempt-exit', 'prepared-exit', 'recorded-exit', 'denied', 'budget', 'budget-denied', 'short-child-before-freeze'))
    args = parser.parse_args()
    host, worker, fixture = [p.resolve() for p in (args.host, args.worker, args.fixture)]
    gate = json.loads(args.gate.read_text(encoding='utf-8'))
    assert gate['status'] == 'PASS' and gate['realAttach'] == 'NOT_RUN'
    for item in gate['inputs']:
        assert sha(Path(item['path'])) == item['sha256'], item['path']
    for path in (host, worker, fixture, Path(__file__).resolve(), Path(__file__).with_name('trace_tree_oracle.py').resolve(), Path(__file__).with_name('trace_n7_partition_oracle.py').resolve(), Path(__file__).with_name('trace_n7_observation.py').resolve(), Path(__file__).with_name('trace_teardown_evidence.py').resolve()):
        assert any(Path(r['path']) == path and r['sha256'] == sha(path) for r in gate['inputs']), path
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    session = out / 'session'
    budget = args.mode.startswith('budget')
    exit_scenario = args.mode in ('pre-exit', 'attempt-exit', 'prepared-exit', 'recorded-exit')
    tree = Tree(fixture, out / 'oracle', depth=0 if budget else 2, fanout=17 if budget else 0)
    driver = None
    result = {'status': 'FAIL', 'mode': args.mode, 'kind': 'REAL_OS_WITH_INDEPENDENT_OWNED_TREE_ORACLE',
              'gateSHA256': sha(args.gate), 'hostSHA256': sha(host), 'workerSHA256': sha(worker), 'fixtureSHA256': sha(fixture)}
    messages = queue.Queue()
    seen = []

    def command(value):
        driver.stdin.write(value + '\n'); driver.stdin.flush()

    def wait(kind, predicate=lambda x: True, timeout=15):
        watchdog = ObservationWatchdog(time.monotonic(), timeout)
        wire_path = session / 'wire.jsonl'
        wire_offset = 0
        identity = None
        while True:
            if wire_path.exists():
                with wire_path.open('r', encoding='utf-8') as stream:
                    stream.seek(wire_offset)
                    while True:
                        begin = stream.tell(); line = stream.readline()
                        if not line.endswith('\n'): wire_offset = begin; break
                        wire_offset = stream.tell(); row = json.loads(line)
                        if row['direction'] != 'worker-host': continue
                        frame = row['frame']
                        if identity is None: identity = (frame['sessionId'], frame['nonce'])
                        assert (frame['sessionId'], frame['nonce']) == identity and frame['protocolVersion'] == 1
                        sequence = frame['batchSequence']
                        assert sequence == watchdog.sequence + 1, 'observer saw invalid worker sequence'
                        watchdog.observe(time.monotonic(), sequence)
            if watchdog.expired(time.monotonic()):
                raise RuntimeError('missing host milestone ' + str(kind) + '; no new worker frame for ' + str(timeout) + 's')
            try:
                item = messages.get(timeout=.1)
            except queue.Empty:
                if driver.poll() is not None:
                    raise RuntimeError('host exited before ' + str(kind))
                continue
            seen.append(item)
            if item.get('kind') in (kind if isinstance(kind, tuple) else (kind,)) and predicate(item):
                return item

    try:
        before = {pid: tree.command(pid, 'g 1') for pid in tree.nodes}
        heartbeats = {pid: tree.command(pid, 'h') for pid in tree.nodes}
        initial_descendants = tree.descendants()
        before_freeze_exit = None
        if args.mode == 'short-child-before-freeze':
            before_freeze_exit = next(p for p in initial_descendants - {tree.root['pid']} if not any(n['parentPid'] == p for n in tree.nodes.values()))
            tree.command(before_freeze_exit, 'q'); tree.wait_exit(before_freeze_exit)
            initial_descendants.remove(before_freeze_exit)
        scope = 'root' if args.mode == 'root' else 'existing-tree'
        with (out / 'host.stdout.jsonl').open('w', encoding='utf-8') as log, (out / 'host.stderr.log').open('wb') as err:
            driver = subprocess.Popen([str(host), str(tree.root['pid']), scope, str(worker), str(session), args.mode],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True, encoding='utf-8', creationflags=subprocess.CREATE_NO_WINDOW)

            def pump():
                for text in driver.stdout:
                    log.write(text); log.flush(); messages.put(json.loads(text))
            threading.Thread(target=pump, daemon=True).start()
            frozen = wait('frozen')
            observer = json.loads((session / 'observer.json').read_text(encoding='utf-8'))
            rows = [p for p in observer['runtimeObservation']['processes'] if p['cycle'] == frozen['observerCycle']]
            by_pid = {p['pid']: p for p in rows}
            # Expected C is independently built from the selected snapshot and owned identity/parent oracle.
            expected = {tree.root['pid']} if scope == 'root' else initial_descendants & set(by_pid)
            assert set(by_pid) == initial_descendants and len(rows) == len(by_pid)
            for pid in by_pid:
                own = tree.nodes[pid]; fact = by_pid[pid]
                assert fact['creationTimeTicks'] == own['creationTimeTicks'] and fact['path'] == own['path']
                assert fact['runtimeArchitecture'] == own['architecture']
                assert fact['id'] == f"p:{pid}:{own['creationTimeTicks']}"
                if pid != tree.root['pid']:
                    assert fact['parentPid'] == own['parentPid']
                    assert fact['parentId'] == by_pid[own['parentPid']]['id']
                    assert int(tree.nodes[own['parentPid']]['creationTimeTicks']) <= int(own['creationTimeTicks'])
            order = [tree.root['pid']] + sorted(expected - {tree.root['pid']}, key=lambda pid: (pid, int(tree.nodes[pid]['creationTimeTicks'])))
            expected_queue = order[:16]
            result['independentExpectedC'] = [by_pid[p]['id'] for p in order]
            result['independentAttemptPrefix'] = [by_pid[p]['id'] for p in expected_queue]
            result['freeze'] = frozen
            late = None
            exited = None
            if args.mode == 'late':
                late = tree.spawn_late()
                before[late['pid']] = tree.command(late['pid'], 'g 1')
                heartbeats[late['pid']] = tree.command(late['pid'], 'h')
                result['causalOrder'] = ['host freeze received', 'actual new child creation and ready', 'record barrier not yet sent']
            if args.mode == 'pre-exit':
                exited = next(p for p in expected_queue[1:] if not any(n['parentPid'] == p for n in tree.nodes.values()))
                tree.command(exited, 'q'); tree.wait_exit(exited)
            command('prepare')
            if args.mode == 'attempt-exit':
                attempted = wait('attempted')
                exited = attempted['pid']; assert exited == expected_queue[1]
                tree.command(exited, 'q'); tree.wait_exit(exited); command('continue')
            stage = wait(('prepared', 'terminal', 'detached'))
            if args.mode == 'prepared-exit' and stage['kind'] == 'prepared':
                exited = next(p for p in expected_queue[1:] if not any(n['parentPid'] == p for n in tree.nodes.values()))
                tree.command(exited, 'q'); tree.wait_exit(exited)
            recording = False
            if stage['kind'] == 'prepared':
                command('record')
                stage = wait(('recording', 'terminal', 'detached'))
                recording = stage['kind'] == 'recording'
            if late and recording:
                result['causalOrder'].append('all applicable initial windows opened after shared record barrier')
            actual = {}
            for pid in list(tree.nodes) if recording else []:
                if pid not in (exited, before_freeze_exit):
                    actual[pid] = tree.command(pid, 'g 1')
            denied = expected_queue[1] if 'denied' in args.mode else None
            if args.mode == 'recorded-exit' and recording:
                exited = next(p for p in expected_queue[1:] if not any(n['parentPid'] == p for n in tree.nodes.values()))
                wait('event', lambda m: m['pid'] == exited and m['api'] == 'GetLocalTime')
                tree.command(exited, 'q'); tree.wait_exit(exited)
            if recording: stage = wait(('detached', 'terminal'), timeout=15)
            host_exit = driver.wait(timeout=5)
            capture = json.loads((session / 'result.json').read_text(encoding='utf-8'))
            if budget or exit_scenario:
                assert host_exit in (0, 1)
                if capture['driverStatus'] == 'FAIL':
                    allowed = ('TRACE_TIMEOUT', 'CLEANUP_UNCONFIRMED', 'IPC_ERROR') if budget else ('CLEANUP_UNCONFIRMED',)
                    assert capture['driverFailure']['code'] in allowed, 'unexpected driver failure'
                    assert capture['driverFailure']['message'] == capture['error']
            else:
                assert host_exit == 0 and capture['driverStatus'] == 'PASS' and capture['cleanup']['cleanupStatus'] == 'complete' and capture['workerExitCode'] == 0
            wire = [json.loads(line) for line in (session / 'wire.jsonl').read_text(encoding='utf-8').splitlines()]
            attempts = capture['acceptedAttemptLedger']
            sent_attempts = [r['frame']['body']['processId'] for r in wire if r['direction'] == 'worker-host' and r['frame']['opcode'] == 'attachAttemptStarted']
            assert len(sent_attempts) == len(set(sent_attempts)) and set(sent_attempts) <= set(result['independentAttemptPrefix'])
            assert set(attempts) <= set(sent_attempts)
            causes = {}
            for d in capture['diagnostics']:
                causes.setdefault(d['processId'], set()).add(d['code'])
            for r in wire:
                f = r['frame']
                if r['direction'] == 'worker-host' and f['opcode'] == 'processStopped':
                    causes.setdefault(f['body']['processId'], set()).add(f['body']['reasonCode'])
                if r['direction'] == 'worker-host' and f['opcode'] == 'loss' and (f['body']['lossUnknown'] or f['body']['droppedKnown']):
                    causes.setdefault(f['body']['processId'], set()).add('PROTOCOL_ERROR')
            for marker in seen:
                if marker.get('kind') == 'stopRequested':
                    reason = {'parent_exit': 'PROCESS_EXITED', 'cancelled': 'TRACE_CANCELLED', 'budget': 'TRACE_BUDGET_EXCEEDED', 'backend_error': 'BACKEND_UNAVAILABLE'}.get(marker['reason'])
                    if reason: causes.setdefault(None, set()).add(reason)
            result['partitionOracle'] = validate_partition(capture, result['independentExpectedC'], result['independentAttemptPrefix'], attempts, causes)
            result['actualAcceptedAttemptLedger'] = attempts
            result['actualDriverOutcome'] = capture['driverStatus']
            result['actualDriverFailure'] = capture.get('driverFailure')
            result['cleanup'] = capture['cleanup']
            targets, excluded = capture['targets'], capture['excluded']
            for t in targets + excluded:
                fact = by_pid[t['pid']]
                assert t['processId'] == fact['id'] and t['processEvidenceId'] == fact['evidenceId']
                assert t['creationTimeTicks'] == fact['creationTimeTicks'] and t['path'] == fact['path'] and t['runtimeArchitecture'] == fact['runtimeArchitecture']
            identities = [t['processId'] for t in targets + excluded]
            assert len(identities) == len(set(identities)) and set(identities) == set(result['independentExpectedC'])
            target_pids = {t['pid'] for t in targets}; excluded_pids = {t['pid'] for t in excluded}
            assert not target_pids & excluded_pids and len(targets) <= 16
            assert not {tree.holder['pid'], tree.sibling['pid']} & (target_pids | excluded_pids)
            if late:
                assert late['pid'] not in target_pids | excluded_pids
            if before_freeze_exit: assert before_freeze_exit not in target_pids | excluded_pids
            selected = [e for e in capture['events'] if e['api'] == 'GetLocalTime' or 'GetLocalTime' in e['apiCandidates']]
            expected_calls = set(expected_queue) - ({denied} if denied else set())
            if args.mode in ('pre-exit', 'attempt-exit', 'prepared-exit'):
                expected_calls.remove(exited)
            if budget:
                # Calls are independently issued only after the actual initial-window
                # barrier. A preparation failure cannot invent a call or a window.
                expected_calls = expected_calls & set(actual)
                assert set(e['pid'] for e in selected) <= expected_calls
                assert all(n <= actual[p]['actualCalls'] for p, n in Counter(e['pid'] for e in selected).items())
                # Missing calls may only remain missing with honest incomplete coverage/loss.
                for t in targets:
                    if t['status'] == 'recorded' and t['pid'] in expected_calls:
                        assert Counter(e['pid'] for e in selected)[t['pid']] == 1
            else:
                assert Counter(e['pid'] for e in selected) == Counter({p: 1 for p in expected_calls})
            assert sum(a['count'] for a in capture['aggregates']) == len(capture['events'])
            assert {x for a in capture['aggregates'] for x in a['eventIds']} == {e['eventId'] for e in capture['events']}
            for e in capture['events']:
                p = by_pid[e['pid']]
                assert e['processId'] == p['id'] and e['processEvidenceId'] == p['evidenceId']
                assert e['creationTimeTicks'] == p['creationTimeTicks'] and e['path'] == p['path']
                assert e['sessionId'] == capture['sessionId'] and e['provenance']['processEvidenceId'] == p['evidenceId']
                assert e['provenance']['bindingId'] == e['bindingId'] and e['receivedAt'] and e['observedAt']
            for b in capture['bindings']:
                assert b['processId'] in {t['processId'] for t in targets}
                assert b['processEvidenceId'] == next(t['processEvidenceId'] for t in targets if t['processId'] == b['processId'])
            for t in targets if not budget else []:
                if t['pid'] == denied:
                    assert t['status'] == 'failed' and 'ATTACH_DENIED' in t['reasonCodes']
                elif t['pid'] == exited:
                    assert t['status'] == ('partial' if args.mode == 'recorded-exit' else 'failed') and 'PROCESS_EXITED' in t['reasonCodes']
                else:
                    if exit_scenario:
                        # TR-026 requires actual surviving-target recording/calls,
                        # not the N8 complete-cleanup gate. Partition oracle already
                        # checks window/status/reason truth; cleanup remains exposed.
                        assert t['status'] in ('recorded', 'partial')
                    else:
                        assert t['status'] == 'recorded' and not t['reasonCodes']
            if not budget: assert capture['traceStatus'] == ('partial' if denied or exited else 'complete')
            # Safety/semantics remain mandatory even when no recording was possible.
            for pid in tree.nodes:
                if pid in (exited, before_freeze_exit):
                    continue
                after = tree.command(pid, 'g 1')
                assert before[pid]['lastError'] == after['lastError'] == 0x5a123456
                assert after['actualCalls'] == 1 and after['year'] >= 2020
                if pid in actual: assert actual[pid]['lastError'] == after['lastError'] and actual[pid]['actualCalls'] == 1 and actual[pid]['year'] >= 2020
                assert tree.command(pid, 'h')['value'] > heartbeats[pid]['value']
            result.update(status='PASS', selectedEvents=len(selected), rawEvents=len(capture['events']), traceStatus=capture['traceStatus'],
                          before=before, during=actual, lateChild=late, naturalVictim=exited, beforeFreezeNaturalExit=before_freeze_exit,
                          sourceLevels=['REAL_OS', 'independent owned oracle'] + (['compiled child denial TEST_SEAM'] if denied else []))
    except Exception as error:
        result['error'] = str(error)
        result['status'] = 'FAIL'
        result['assertionFailure'] = error_fact(error)
        result['assertionTraceback'] = traceback.format_exc()
    finally:
        try:
            if driver is not None and driver.poll() is None:
                # Exact owned host only; its Job is restricted to the worker, not targets.
                driver.kill(); driver.wait(timeout=5); result['hostWatchdog'] = 'triggered'
        except Exception as error:
            result['status'] = 'FAIL'; result['hostTeardownFailure'] = error_fact(error)
        persist_final_result(result, tree.finish, out/'result.json')
    print(args.mode, result['status'], result.get('traceStatus'), result.get('selectedEvents'))
    if result['status'] != 'PASS': raise SystemExit(1)


if __name__ == '__main__':
    main()
