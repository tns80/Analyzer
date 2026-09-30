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
from trace_tree_oracle import Tree


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    for name in ('host', 'worker', 'fixture', 'gate', 'output'):
        parser.add_argument(name, type=Path)
    parser.add_argument('mode', choices=('root', 'tree', 'late', 'pre-exit', 'attempt-exit', 'prepared-exit', 'recorded-exit', 'denied', 'budget', 'budget-denied'))
    args = parser.parse_args()
    host, worker, fixture = [p.resolve() for p in (args.host, args.worker, args.fixture)]
    gate = json.loads(args.gate.read_text(encoding='utf-8'))
    assert gate['status'] == 'PASS' and gate['realAttach'] == 'NOT_RUN'
    for item in gate['inputs']:
        assert sha(Path(item['path'])) == item['sha256'], item['path']
    for path in (host, worker, fixture, Path(__file__).resolve(), Path(__file__).with_name('trace_tree_oracle.py').resolve()):
        assert any(Path(r['path']) == path and r['sha256'] == sha(path) for r in gate['inputs']), path
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    session = out / 'session'
    budget = args.mode.startswith('budget')
    tree = Tree(fixture, out / 'oracle', depth=0 if budget else 2, fanout=17 if budget else 0)
    driver = None
    result = {'status': 'FAIL', 'mode': args.mode, 'kind': 'REAL_OS_WITH_INDEPENDENT_OWNED_TREE_ORACLE',
              'gateSHA256': sha(args.gate), 'hostSHA256': sha(host), 'workerSHA256': sha(worker), 'fixtureSHA256': sha(fixture)}
    messages = queue.Queue()
    seen = []

    def command(value):
        driver.stdin.write(value + '\n'); driver.stdin.flush()

    def wait(kind, predicate=lambda x: True, timeout=15):
        deadline = time.monotonic() + timeout
        while True:
            if time.monotonic() >= deadline:
                raise RuntimeError('missing host milestone ' + kind)
            try:
                item = messages.get(timeout=.1)
            except queue.Empty:
                if driver.poll() is not None:
                    raise RuntimeError('host exited before ' + kind)
                continue
            seen.append(item)
            if item.get('kind') == kind and predicate(item):
                return item

    try:
        before = {pid: tree.command(pid, 'g 1') for pid in tree.nodes}
        heartbeats = {pid: tree.command(pid, 'h') for pid in tree.nodes}
        initial_descendants = tree.descendants()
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
            wait('prepared')
            if args.mode == 'prepared-exit':
                exited = next(p for p in expected_queue[1:] if not any(n['parentPid'] == p for n in tree.nodes.values()))
                tree.command(exited, 'q'); tree.wait_exit(exited)
            command('record')
            wait('recording')
            if late:
                result['causalOrder'].append('all applicable initial windows opened after shared record barrier')
            actual = {}
            for pid in list(tree.nodes):
                if pid != exited:
                    actual[pid] = tree.command(pid, 'g 1')
            denied = expected_queue[1] if 'denied' in args.mode else None
            if args.mode == 'recorded-exit':
                exited = next(p for p in expected_queue[1:] if not any(n['parentPid'] == p for n in tree.nodes.values()))
                wait('event', lambda m: m['pid'] == exited and m['api'] == 'GetLocalTime')
                tree.command(exited, 'q'); tree.wait_exit(exited)
            wait('detached', timeout=15)
            assert driver.wait(timeout=5) == 0
            capture = json.loads((session / 'result.json').read_text(encoding='utf-8'))
            assert capture['driverStatus'] == 'PASS' and capture['cleanup']['cleanupStatus'] == 'complete' and capture['workerExitCode'] == 0
            targets, excluded = capture['targets'], capture['excluded']
            identities = [t['processId'] for t in targets + excluded]
            assert len(identities) == len(set(identities)) and set(identities) == set(result['independentExpectedC'])
            target_pids = {t['pid'] for t in targets}; excluded_pids = {t['pid'] for t in excluded}
            assert not target_pids & excluded_pids and len(targets) <= 16
            assert not {tree.holder['pid'], tree.sibling['pid']} & (target_pids | excluded_pids)
            if late:
                assert late['pid'] not in target_pids | excluded_pids
            assert [t['pid'] for t in targets] == [p for p in expected_queue if not(args.mode == 'pre-exit' and p == exited)]
            for t in excluded:
                expected_reason = 'CHILD_DISAPPEARED' if t['pid'] == exited else 'PROCESS_BUDGET'
                assert t['reasonCode'] == expected_reason
            selected = [e for e in capture['events'] if e['api'] == 'GetLocalTime' or 'GetLocalTime' in e['apiCandidates']]
            expected_calls = set(expected_queue) - ({denied} if denied else set())
            if args.mode in ('pre-exit', 'attempt-exit', 'prepared-exit'):
                expected_calls.remove(exited)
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
            for t in targets:
                if t['pid'] == denied:
                    assert t['status'] == 'failed' and 'ATTACH_DENIED' in t['reasonCodes']
                elif t['pid'] == exited:
                    assert t['status'] == ('partial' if args.mode == 'recorded-exit' else 'failed') and 'PROCESS_EXITED' in t['reasonCodes']
                else:
                    assert t['status'] == 'recorded' and not t['reasonCodes']
            assert capture['traceStatus'] == ('partial' if budget or denied or exited else 'complete')
            for pid in actual:
                if pid == exited:
                    continue
                after = tree.command(pid, 'g 1')
                assert before[pid]['lastError'] == actual[pid]['lastError'] == after['lastError'] == 0x5a123456
                assert actual[pid]['actualCalls'] == after['actualCalls'] == 1 and actual[pid]['year'] >= 2020 and after['year'] >= 2020
                assert tree.command(pid, 'h')['value'] > heartbeats[pid]['value']
            result.update(status='PASS', selectedEvents=len(selected), rawEvents=len(capture['events']), traceStatus=capture['traceStatus'],
                          before=before, during=actual, lateChild=late, naturalVictim=exited,
                          sourceLevels=['REAL_OS', 'independent owned oracle'] + (['compiled child denial TEST_SEAM'] if denied else []))
    except Exception as error:
        result['error'] = str(error)
        raise
    finally:
        if driver is not None and driver.poll() is None:
            # Exact owned host only; its Job is restricted to the worker, not targets.
            driver.kill(); driver.wait(timeout=5); result['hostWatchdog'] = 'triggered'
        tree.finish()
        result['allOwnedNaturalExitCodes'] = [0] * len(tree.nodes)
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(args.mode, result['status'], result['traceStatus'], result['selectedEvents'])


if __name__ == '__main__':
    main()
