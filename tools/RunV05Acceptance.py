"""Live V0.5 (P1) end-to-end acceptance suite: B01, B04, B05, B07, B08, B09, B10, B11."""
import ctypes
import json
import pathlib
import subprocess
import sys
import threading
import time
import uuid

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
k32.CreateEventW.restype = ctypes.c_void_p
k32.SetEvent.argtypes = [ctypes.c_void_p]
k32.CloseHandle.argtypes = [ctypes.c_void_p]
k32.GenerateConsoleCtrlEvent.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
k32.GenerateConsoleCtrlEvent.restype = ctypes.c_int

CTRL_BREAK_EVENT = 1
CREATE_NEW_PROCESS_GROUP = 0x00000200


def validate(validator: pathlib.Path, report_path: pathlib.Path, expected_rev: int = 7):
    v = subprocess.run([str(validator), str(report_path)], capture_output=True, text=True)
    if v.returncode != 0:
        raise AssertionError(f'Validator failed on {report_path}: rc={v.returncode} err={v.stderr}')
    res = json.loads(v.stdout)
    assert res['status'] == 'PASS' and res['schemaRevision'] == expected_rev, f'Unexpected validator output: {res}'


def run_with_events(cmd, on_phase=None, creationflags=0, timeout=30):
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        creationflags=creationflags,
    )
    stderr_lines = []

    def pump():
        while True:
            line = proc.stderr.readline()
            if not line:
                break
            stderr_lines.append(line.strip())
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if on_phase:
                on_phase(proc, msg)

    t = threading.Thread(target=pump)
    t.start()
    stdout_data = proc.stdout.read()
    proc.wait(timeout=timeout)
    t.join()
    return proc.returncode, stdout_data, stderr_lines


def test_b01_b05_all10_and_caller_dll(analyzer, oracle, validator, out_dir):
    go_n = 'Local\\v05_go_' + uuid.uuid4().hex
    end_n = 'Local\\v05_end_' + uuid.uuid4().hex
    h_go = k32.CreateEventW(None, True, False, go_n)
    h_end = k32.CreateEventW(None, True, False, end_n)
    rep = out_dir / 'b01_all10_caller.json'
    log = out_dir / 'b01_oracle.jsonl'
    for p in (rep, log):
        if p.exists():
            p.unlink()

    def on_phase(_proc, msg):
        if msg.get('phase') == 'open':
            k32.SetEvent(h_go)
        elif msg.get('phase') == 'close':
            k32.SetEvent(h_end)

    cmd = [
        str(analyzer), 'run', '--exe', str(oracle), '--end-target',
        '--duration-ms', '2500', '--verbose', '--json', '--output', str(rep),
        '--', 'all10', go_n, end_n, str(log),
    ]
    rc, _, err = run_with_events(cmd, on_phase=on_phase)
    k32.CloseHandle(h_go)
    k32.CloseHandle(h_end)
    assert rc == 0, f'B01 failed rc={rc}: {err}'
    validate(validator, rep, 7)

    r = json.loads(rep.read_text(encoding='utf-8'))
    bo = r['behavioralObservation']
    assert bo['status'] == 'complete'
    assert bo['window']['integrity'] == 'complete'
    assert bo['window']['startupCovered'] is False
    assert bo['cleanup']['status'] == 'confirmed'
    assert bo['loss']['droppedKnown'] == 0 and not bo['loss']['lossUnknown']
    events = bo['events']
    # Expected 15 direct EXE calls + 2 dynamic DLL calls = 17 calls
    assert len(events) == 17, f'Expected 17 events (15 EXE + 2 DLL), got {len(events)}: {[(e["api"], e["callerModule"]["name"]) for e in events]}'
    expected_prefix = [
        ('GetLocalTime', 'not_applicable', 'system_default_requested'),
        ('GetTimeZoneInformation', 'not_applicable', 'system_default_requested'),
        ('GetDynamicTimeZoneInformation', 'not_applicable', 'system_default_requested'),
        ('SystemTimeToTzSpecificLocalTime', 'null', 'system_default_requested'),
        ('SystemTimeToTzSpecificLocalTime', 'non_null', 'explicit_argument'),
        ('GetTimeZoneInformationForYear', 'null', 'system_default_requested'),
        ('GetTimeZoneInformationForYear', 'non_null', 'explicit_argument'),
        ('SystemTimeToTzSpecificLocalTimeEx', 'null', 'system_default_requested'),
        ('SystemTimeToTzSpecificLocalTimeEx', 'non_null', 'explicit_argument'),
        ('TzSpecificLocalTimeToSystemTime', 'null', 'system_default_requested'),
        ('TzSpecificLocalTimeToSystemTime', 'non_null', 'explicit_argument'),
        ('TzSpecificLocalTimeToSystemTimeEx', 'null', 'system_default_requested'),
        ('TzSpecificLocalTimeToSystemTimeEx', 'non_null', 'explicit_argument'),
        ('FileTimeToLocalFileTime', 'not_applicable', 'system_default_requested'),
        ('LocalFileTimeToFileTime', 'not_applicable', 'system_default_requested'),
        ('GetLocalTime', 'not_applicable', 'system_default_requested'),
        ('GetTimeZoneInformation', 'not_applicable', 'system_default_requested'),
    ]
    actual = [(e['api'], e['timezoneArgument'], e['timezoneContext']) for e in events]
    assert actual == expected_prefix, f'Mismatch:\nactual={actual}\nexpected={expected_prefix}'
    # B05: first 15 resolved to v05_oracle_fixture.exe, last 2 resolved to dynamically loaded v05_caller_dll.dll!
    for idx in range(15):
        cm = events[idx]['callerModule']
        assert cm['status'] == 'resolved', f'Event {idx} caller unresolved: {cm}'
        assert cm['name'].lower() == 'v05_oracle_fixture.exe', f'Event {idx} wrong caller: {cm}'
        assert cm['moduleEvidenceId'].startswith('r:')
    for idx in (15, 16):
        cm = events[idx]['callerModule']
        assert cm['status'] == 'resolved', f'DLL Event {idx} caller unresolved: {cm}'
        assert cm['name'].lower() == 'v05_caller_dll.dll', f'DLL Event {idx} wrong caller: {cm}'
        assert cm['moduleEvidenceId'].startswith('r:')
    # Ensure zero raw pointer leakage
    raw_text = rep.read_text(encoding='utf-8')
    assert '"returnAddress"' not in raw_text
    print(f'[PASS] B01+B03+B05+B08: 10/10 APIs (17/17 calls, 0 dropped), EXE vs dynamic DLL caller attribution verified, jobObjectBound={bo["cleanup"]["jobObjectBound"]}')


def test_b04_startup_capture(analyzer, oracle, validator, out_dir):
    rep = out_dir / 'b04_startup.json'
    log = out_dir / 'b04_startup.jsonl'
    for p in (rep, log):
        if p.exists():
            p.unlink()
    cmd = [
        str(analyzer), 'run', '--exe', str(oracle), '--end-target',
        '--capture-from-startup', '--duration-ms', '2000', '--json', '--output', str(rep),
        '--', 'startup', str(log),
    ]
    rc, _, err = run_with_events(cmd)
    assert rc == 0, f'B04 failed rc={rc}: {err}'
    validate(validator, rep, 7)
    r = json.loads(rep.read_text(encoding='utf-8'))
    bo = r['behavioralObservation']
    assert bo['status'] == 'complete'
    assert bo['window']['startupCovered'] is True
    assert bo['window']['integrity'] == 'complete'
    assert 'LOADER_PRE_ATTACH_NOT_COVERED' in r['capabilityResults'][8]['limitations']
    assert 'STARTUP_NOT_COVERED' not in r['capabilityResults'][8]['limitations']
    assert any(e['api'] == 'GetLocalTime' for e in bo['events']), f'Startup GetLocalTime missed! events={bo["events"]}'
    print(f'[PASS] B04: startup global-ctor GetLocalTime captured ({len(bo["events"])} event(s), startupCovered=True, closeReason={bo["window"]["closeReason"]})')


def test_b09_max_events_gate_close(analyzer, oracle, validator, out_dir):
    go_n = 'Local\\v05_b09_go_' + uuid.uuid4().hex
    end_n = 'Local\\v05_b09_end_' + uuid.uuid4().hex
    h_go = k32.CreateEventW(None, True, False, go_n)
    h_end = k32.CreateEventW(None, True, False, end_n)
    rep = out_dir / 'b09_max_events.json'
    if rep.exists():
        rep.unlink()

    def on_phase(_proc, msg):
        if msg.get('phase') == 'open':
            k32.SetEvent(h_go)
        elif msg.get('phase') == 'close':
            k32.SetEvent(h_end)

    cmd = [
        str(analyzer), 'run', '--exe', str(oracle), '--end-target',
        '--duration-ms', '3000', '--max-events', '3', '--verbose', '--json', '--output', str(rep),
        '--', 'burst', go_n, end_n,
    ]
    rc, _, err = run_with_events(cmd, on_phase=on_phase)
    k32.CloseHandle(h_go)
    k32.CloseHandle(h_end)
    # Expected exitCode 8 (partial behavioral observation due to event_limit_reached)
    assert rc == 8, f'B09 expected exit 8, got {rc}: {err}'
    validate(validator, rep, 7)
    r = json.loads(rep.read_text(encoding='utf-8'))
    bo = r['behavioralObservation']
    assert bo['status'] == 'partial'
    assert bo['window']['closeReason'] == 'event_limit_reached'
    assert bo['window']['integrity'] == 'incomplete'
    assert len(bo['events']) == 3
    assert bo['loss']['retained'] == 3
    print(f'[PASS] B09: max-events=3 closed gate immediately (retained=3, discarded={bo["loss"]["discardedKnown"]}, closeReason=event_limit_reached)')


def test_b07_interactive_user_stop(analyzer, oracle, validator, out_dir):
    rep = out_dir / 'b07_interactive.json'
    if rep.exists():
        rep.unlink()
    signaled = {'done': False}

    def on_phase(proc, msg):
        if msg.get('phase') == 'interactive_ready' and not signaled['done']:
            signaled['done'] = True
            def send_break():
                time.sleep(0.25)
                k32.GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, proc.pid)
            threading.Thread(target=send_break, daemon=True).start()

    cmd = [
        str(analyzer), 'run', '--exe', str(oracle), '--end-target',
        '--capture-from-startup', '--interactive', '--duration-ms', '15000',
        '--verbose', '--json', '--output', str(rep),
        '--', 'idle',
    ]
    rc, _, err = run_with_events(cmd, on_phase=on_phase, creationflags=CREATE_NEW_PROCESS_GROUP)
    assert rc == 0, f'B07 failed rc={rc}: {err}'
    validate(validator, rep, 7)
    r = json.loads(rep.read_text(encoding='utf-8'))
    bo = r['behavioralObservation']
    assert bo['status'] == 'complete'
    assert bo['window']['closeReason'] == 'user_stop'
    assert bo['window']['integrity'] == 'complete'
    assert bo['cleanup']['status'] == 'confirmed'
    assert any(e['api'] == 'GetLocalTime' for e in bo['events'])
    print(f'[PASS] B07: interactive mode stopped cleanly via CTRL_BREAK (closeReason=user_stop, integrity=complete, events={len(bo["events"])})')


def test_b11_ordinary_targets(analyzer, validator, out_dir):
    # Target 1: ping.exe (ordinary zero-event window)
    rep1 = out_dir / 'b11_ping.json'
    if rep1.exists():
        rep1.unlink()
    rc, _, err = run_with_events([
        str(analyzer), 'run', '--exe', r'C:\Windows\System32\ping.exe',
        '--end-target', '--duration-ms', '2500', '--json', '--output', str(rep1),
        '--', '-n', '2', '127.0.0.1',
    ])
    assert rc == 0, f'B11 ping failed rc={rc}: {err}'
    validate(validator, rep1, 7)
    r1 = json.loads(rep1.read_text(encoding='utf-8'))
    assert r1['behavioralObservation']['status'] == 'complete'

    # Target 2: w32tm.exe /tz (ordinary Windows x64 system tool that queries GetTimeZoneInformation at startup!)
    rep2 = out_dir / 'b11_w32tm_tz.json'
    if rep2.exists():
        rep2.unlink()
    rc2, _, err2 = run_with_events([
        str(analyzer), 'run', '--exe', r'C:\Windows\System32\w32tm.exe',
        '--end-target', '--capture-from-startup', '--duration-ms', '3000', '--json', '--output', str(rep2),
        '--', '/tz',
    ])
    # w32tm.exe /tz exits very fast so Observer either succeeds (rc=0) or reports PROCESS_EXITED (rc=7) while startup behavioral capture completes
    assert rc2 in (0, 7), f'B11 w32tm.exe unexpected rc={rc2}: {err2}'
    validate(validator, rep2, 7)
    r2 = json.loads(rep2.read_text(encoding='utf-8'))
    bo2 = r2['behavioralObservation']
    assert bo2['status'] == 'complete', f'w32tm.exe behavioral status={bo2["status"]}'
    assert bo2['window']['startupCovered'] is True
    assert len(bo2['events']) >= 1, 'Expected w32tm.exe /tz to capture >=1 real Win32 timezone API call!'
    apis_hit = sorted({e['api'] for e in bo2['events']})
    callers = sorted({e['callerModule']['name'] or e['callerModule']['reason'] for e in bo2['events']})
    print(f'[PASS] B11: ordinary targets passed (ping.exe=complete; w32tm.exe /tz: events={len(bo2["events"])}, apis={apis_hit}, callers={callers})')


def main():
    bin_dir = pathlib.Path(sys.argv[1])
    out_dir = pathlib.Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)
    analyzer = bin_dir / 'analyzer.exe'
    oracle = bin_dir / 'v05_oracle_fixture.exe'
    validator = bin_dir / 'trace_report_validate.exe'
    repo_root = pathlib.Path(__file__).resolve().parents[1]

    # B10: verify validator still accepts frozen rev6 report
    validate(validator, repo_root / 'tests/data/wp_c_basis_report.json', 6)
    print('[PASS] B10: offline validator backward compatibility with frozen rev6 report verified.')

    test_b01_b05_all10_and_caller_dll(analyzer, oracle, validator, out_dir)
    test_b04_startup_capture(analyzer, oracle, validator, out_dir)
    test_b09_max_events_gate_close(analyzer, oracle, validator, out_dir)
    test_b07_interactive_user_stop(analyzer, oracle, validator, out_dir)
    test_b11_ordinary_targets(analyzer, validator, out_dir)
    print('[OK] All V0.5 live acceptance checks PASSED.')


if __name__ == '__main__':
    main()
