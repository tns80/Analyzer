"""TEST_ONLY unattached fixture/reader proof. Never launches Analyzer attach."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from trace_n8_fixture import HeldFixture
from trace_n8_oracle_io import ReaderCapture, localtime_workload, held_process_fact
from trace_n8_control_real import finalize, SMALL_MAX_COMMANDS
from trace_teardown_evidence import error_fact

def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def main():
    p = argparse.ArgumentParser(); p.add_argument('build', type=Path); p.add_argument('output', type=Path)
    p.add_argument('--controller', type=Path, required=True); a = p.parse_args()
    out = a.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    result = {'kind': 'TEST_ONLY_UNATTACHED_CONTROLLER_ORACLE_PROOF', 'status': 'FAIL',
              'targetAttach': 'NOT_RUN', 'fixtureABIChanged': False, 'cases': [], 'inputs': []}
    def add(path): result['inputs'].append({'path': str(path.resolve()), 'sha256': sha(path)})
    def proof(name, body):
        row = {'name': name, 'status': 'FAIL'}; result['cases'].append(row)
        body(row); row['status'] = 'PASS'
    try:
        for name in ('trace_n8_fixture.py', 'trace_n8_oracle_io.py', 'trace_n8_control_real.py',
                     'trace_teardown_evidence.py', 'trace_timezone_oracle.py', 'trace_tree_oracle.py',
                     'trace_n8_oracle_tests.py', 'trace_timezone_fixture.cpp', 'trace_n8_controller.cpp'):
            add(Path(__file__).resolve().parent / name)
        add(a.controller); add(Path(sys.executable))
        for arch in ('x64', 'x86'):
            binary = (a.build / ('timezone-' + arch) / 'Release/trace_timezone_fixture.exe').resolve(); add(binary)
            def supported(row, repeat=False):
                directory = out / row['name']; directory.mkdir()
                fixture = HeldFixture(binary, directory / 'oracle.jsonl')
                try:
                    ready = fixture.next(); assert ready['pointerWidth'] == (8 if arch == 'x64' else 4)
                    fixture.command('h'); row['heartbeat'] = fixture.next(); assert row['heartbeat']['kind'] == 'heartbeat'
                    workload = localtime_workload(fixture, SMALL_MAX_COMMANDS * (2 if repeat else 1))
                    row['workload'] = workload
                    assert workload['actualCalls'] == (56 if repeat else 28)
                    assert all(r['actualCalls'] == 28 and r['actualThreads'] == 4 for r in workload['commands'])
                    assert all(x['completedAtNs'] <= y['startedAtNs'] for x, y in zip(workload['commands'], workload['commands'][1:]))
                finally:
                    row['exitCode'] = fixture.finish(); row['heldExit'] = fixture.exit_record; row['commandLedger'] = fixture.commands
                assert row['exitCode'] == 0 and row['heldExit']['finalOwnedTargetState'] == 'EXIT_ZERO'
                assert row['heldExit']['markerPresent'] and row['heldExit']['readers']['status'] == 'PASS'
            proof('supported-7x4-' + arch, supported)
            proof('repeated-supported-' + arch, lambda row: supported(row, True))
            def rejected(row):
                directory = out / row['name']; directory.mkdir()
                fixture = HeldFixture(binary, directory / 'oracle.jsonl'); fixture.next()
                try:
                    fixture.command('call GetLocalTime 1000 1 null'); fixture.next()
                    raise AssertionError('unsupported command unexpectedly accepted')
                except RuntimeError as error: row['primary'] = error_fact(error)
                try: fixture.finish()
                except RuntimeError as error: row['teardown'] = error_fact(error)
                row['heldExit'] = fixture.exit_record; row['commands'] = fixture.commands
                assert fixture.exit_record['finalOwnedTargetState'] == 'EXIT_NONZERO'
                assert fixture.exit_record['observations'][-1]['exitCode'] == 4
                assert not any(r.get('kind') == 'call' for r in fixture.commands[0]['replies'])
                assert 'bad oracle command' in row['primary']['message']
                assert fixture.exit_record['readers']['status'] == 'PASS'
            proof('unsupported-1000-exit4-' + arch, rejected)

        helper = "import sys,time,json;sys.stdin.readline();time.sleep(.03);print(json.dumps({'kind':'OWNED_READER_TEST_LITERAL'}),flush=True);print('owned stderr EOF proof',file=sys.stderr,flush=True)"
        def overlap(row):
            directory = out / row['name']; directory.mkdir()
            binary = a.build / 'timezone-x64/Release/trace_timezone_fixture.exe'
            fixture = HeldFixture(binary.resolve(), directory / 'oracle.jsonl'); fixture.next()
            process = subprocess.Popen([sys.executable, '-c', helper], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                       creationflags=subprocess.CREATE_NO_WINDOW)
            capture = ReaderCapture(process, directory)
            durable = {'status': 'FAIL', 'primary': {'status': 'NOT_RUN'}}
            try:
                fixture.command('call GetLocalTime 1000 1 null'); fixture.next()
            except RuntimeError as error: durable['primary'] = {'status': 'FAIL', 'error': error_fact(error)}
            process.stdin.write('go\n'); process.stdin.flush()
            finalize(durable, directory, fixture, process, capture, [])
            saved = json.loads((directory / 'result.json').read_text())
            assert saved['primary']['status'] == 'FAIL' and saved['fixtureTeardown']['status'] == 'FAIL'
            assert 'bad oracle command' in saved['primary']['error']['message']
            assert saved['readers']['status'] == 'PASS' and saved['controllerOSExit']['state'] == 'EXIT_ZERO'
            assert saved['heldExit']['observations'][-1]['exitCode'] == 4
            assert saved['fixtureReaders']['status'] == 'PASS'
            for r in saved['readers']['readers'].values():
                assert r['eofAtNs'] <= r['joinObservedAtNs'] <= r['logClosedAtNs']
            row['resultPath'] = str(directory / 'result.json')
            row['separatePrimaryTeardownReaderAndOSObservations'] = 'PASS'
        proof('primary-fixture-error-reader-overlap', overlap)

        def old_closed(row):
            directory = out / row['name']; directory.mkdir()
            process = subprocess.Popen([sys.executable, '-c', helper], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                       creationflags=subprocess.CREATE_NO_WINDOW)
            log = (directory / 'old.stdout.log').open('w', encoding='utf-8'); failures = []
            def old_reader():
                try:
                    for line in process.stdout: log.write(line); log.flush()
                except Exception as error: failures.append(error_fact(error))
            thread = threading.Thread(target=old_reader); thread.start()
            log.close()  # Reproduce original with-block exception unwinding.
            process.stdin.write('go\n'); process.stdin.flush(); process.stdin.close()
            process.wait(timeout=5); thread.join(timeout=5)
            row['observed'] = failures; row['heldExit'] = held_process_fact(process)
            assert not thread.is_alive() and len(failures) == 1 and failures[0]['type'] == 'ValueError'
            assert row['heldExit']['state'] == 'EXIT_ZERO'
            row['oldImplementationOutcome'] = 'FAIL_CLOSED_LOG_REPRODUCED'
        proof('old-reader-close-before-EOF', old_closed)

        def parse_error(row):
            directory = out / row['name']; directory.mkdir()
            process = subprocess.Popen([sys.executable, '-c', "print('not json',flush=True)"],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       creationflags=subprocess.CREATE_NO_WINDOW)
            capture = ReaderCapture(process, directory); process.wait(timeout=5)
            row['readerResult'] = capture.finish(); row['heldExit'] = held_process_fact(process)
            assert row['readerResult']['status'] == 'FAIL'
            stdout = row['readerResult']['readers']['stdout']
            assert stdout['exceptions'] and stdout['eof'] and stdout['joined'] and stdout['logClosed']
            assert stdout['eofAtNs'] <= stdout['joinObservedAtNs'] <= stdout['logClosedAtNs']
            assert row['heldExit']['state'] == 'EXIT_ZERO'
        proof('reader-exception-persists-with-EOF-and-join', parse_error)

        def max4(row):
            code = (Path(__file__).parent / 'trace_n8_controller.cpp').read_text(encoding='utf-8-sig')
            assert 'Limits limits;if(mode==L"small-max-events")limits.maxEvents=4;' in code
            assert SMALL_MAX_COMMANDS == ('call GetLocalTime 7 4 null',)
            test = subprocess.run([str(a.controller.resolve()), '--self-test'], capture_output=True, text=True, timeout=15)
            (out / 'controller-self-check.log').write_text(test.stdout + test.stderr, encoding='utf-8')
            assert test.returncode == 0 and json.loads(test.stdout)['status'] == 'PASS'
            row['requestedMaxEvents'] = 4; row['controllerSHA256'] = sha(a.controller)
        proof('unchanged-maxEvents4-fixed-controller', max4)
        result['status'] = 'PASS'
    except Exception as error: result['error'] = error_fact(error)
    finally:
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'status': result['status'], 'cases': len(result['cases']), 'targetAttach': 'NOT_RUN', 'error': result.get('error')}))
    return 0 if result['status'] == 'PASS' else 1

if __name__ == '__main__': raise SystemExit(main())

