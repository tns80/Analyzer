import ctypes, json, pathlib, subprocess, sys, threading, time, signal, uuid

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
k32.CreateEventW.restype = ctypes.c_void_p
k32.SetEvent.argtypes = [ctypes.c_void_p]
k32.CloseHandle.argtypes = [ctypes.c_void_p]

bin_dir = pathlib.Path(sys.argv[1]).resolve()
x86_dir = pathlib.Path(sys.argv[2]).resolve()
out_dir = pathlib.Path(sys.argv[3]).resolve()
out_dir.mkdir(parents=True, exist_ok=True)

analyzer = bin_dir / 'analyzer.exe'
validator = bin_dir / 'trace_report_validate.exe'
oracle_v05 = bin_dir / 'v05_oracle_fixture.exe'
oracle_v06 = bin_dir / 'v06_oracle_fixture.exe'
oracle_x86 = x86_dir / 'v06_oracle_x86.exe'
repo_root = pathlib.Path(__file__).resolve().parents[1]

def run_cmd(args, timeout=30):
    res = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout)
    return res.returncode, res.stdout, res.stderr

def validate_report(path):
    rc, out, err = run_cmd([validator, path])
    if rc != 0:
        raise AssertionError(f'Validator failed on {path} (rc={rc}): {out} {err}')

def load_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding='utf-8'))

# 1. C06: Backward compatibility on historical rev6 report
rev6_sample = repo_root / 'tests/data/wp_c_basis_report.json'
validate_report(rev6_sample)
print('[PASS] C06a: Historical rev6 report passes trace_report_validate')

# 2. C01+C02: Rev8 analyze + modern baseline reuse in observe --baseline
analyze_out = out_dir / 'c01-analyze-oracle.json'
rc, out, err = run_cmd([analyzer, 'analyze', oracle_v06, '--json', '--output', analyze_out])
assert rc == 0, f'C01 analyze failed rc={rc}: {err}'
validate_report(analyze_out)
ar = load_json(analyze_out)
assert ar['schemaRevision'] == 8 and ar['analyzerVersion'] == '0.6.0'
assert ar['staticAnalysis']['imports']['delay']['status'] in ('not_applicable', 'complete')
assert 'NO_DELAY_IMPORT_PARSING' not in ar['limitations']
print('[PASS] C01: Rev8 static analyze report validated (delay import parsing active)')

# Spawn an idle target so observe --baseline can attach read-only
idle_proc = subprocess.Popen([str(oracle_v05), 'idle'])
try:
    time.sleep(0.25)
    base_v05 = out_dir / 'c02-base-v05.json'
    rc, _, err = run_cmd([analyzer, 'analyze', oracle_v05, '--json', '--output', base_v05])
    assert rc == 0, f'C02 base analyze failed: {err}'
    obs_out = out_dir / 'c02-observe-baseline.json'
    rc, _, err = run_cmd([analyzer, 'observe', '--baseline', base_v05, '--pid', str(idle_proc.pid), '--json', '--output', obs_out])
    assert rc == 0, f'C02 observe --baseline failed rc={rc}: {err}'
    validate_report(obs_out)
    obs = load_json(obs_out)
    for i in (1, 2, 3, 4):
        assert obs['capabilityResults'][i]['origin'] == 'BASELINE_REUSED', f'cap {i} origin={obs["capabilityResults"][i]["origin"]}'
    print('[PASS] C02: Modern Rev8 static report reused in observe --baseline (BASELINE_REUSED)')
finally:
    idle_proc.terminate()
    try:
        idle_proc.wait(timeout=3)
    except Exception:
        idle_proc.kill()

# 3. V0.5 core regression under Rev8: 10-API + callerModule + startupCovered + interactive
go_n = 'Local\\v06_go_' + uuid.uuid4().hex
end_n = 'Local\\v06_end_' + uuid.uuid4().hex
h_go = k32.CreateEventW(None, True, False, go_n)
h_end = k32.CreateEventW(None, True, False, end_n)
r_all = out_dir / 'v05-all10.json'
log_all = out_dir / 'v05-all10.log'
proc_all = subprocess.Popen(
    [str(analyzer), 'run', '--exe', str(oracle_v05), '--end-target', '--duration-ms', '2500', '--verbose', '--json', '--output', str(r_all), '--', 'all10', go_n, end_n, str(log_all)],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1
)
err_lines = []
def pump_all():
    for line in proc_all.stderr:
        err_lines.append(line.strip())
        try:
            msg = json.loads(line)
            if msg.get('phase') == 'open': k32.SetEvent(h_go)
            elif msg.get('phase') == 'close': k32.SetEvent(h_end)
        except Exception:
            pass
t_all = threading.Thread(target=pump_all); t_all.start()
proc_all.stdout.read(); proc_all.wait(timeout=30); t_all.join()
k32.CloseHandle(h_go); k32.CloseHandle(h_end)
assert proc_all.returncode == 0, f'all10 failed rc={proc_all.returncode}: {err_lines}'
validate_report(r_all)
d_all = load_json(r_all)
bo = d_all['behavioralObservation']
assert bo['status'] == 'complete' and len(bo['events']) == 17 and bo['loss']['droppedKnown'] == 0
callers = {e['callerModule']['name'].lower() for e in bo['events'] if e['callerModule']['status'] == 'resolved'}
assert 'v05_oracle_fixture.exe' in callers and 'v05_caller_dll.dll' in callers, f'callers={callers}'
print(f'[PASS] V05-Core (Rev8): 10/10 APIs, 17/17 calls, callers={sorted(callers)}')

r_start = out_dir / 'v05-startup.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', oracle_v05, '--end-target', '--capture-from-startup', '--duration-ms', '1500', '--json', '--output', r_start, '--', 'startup'])
assert rc == 0, f'startup failed rc={rc}: {err}'
validate_report(r_start)
assert load_json(r_start)['behavioralObservation']['window']['startupCovered'] is True
print('[PASS] V05-Startup (Rev8): C++ static initializer captured, startupCovered=True')

# 4. C03: Whitelisted timezone registry tracing (--trace-registry) + non-whitelisted privacy isolation
r_reg = out_dir / 'c03-registry.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', oracle_v06, '--end-target', '--capture-from-startup', '--trace-registry', '--duration-ms', '2500', '--json', '--output', r_reg, '--', 'reg'])
assert rc == 0, f'C03 reg failed rc={rc}: {err}'
validate_report(r_reg)
d_reg = load_json(r_reg)
bo = d_reg['behavioralObservation']
assert bo['status'] == 'complete', f'C03 status={bo["status"]}'
assert d_reg['capabilityResults'][9]['status'] == 'COMPLETE'
assert bo['registryFindings']['requested'] is True and bo['registryFindings']['status'] == 'observed'
reg_events = bo['registryEvents']
assert len(reg_events) >= 4, f'Expected >=4 registry events, got {len(reg_events)}'
keys = {e['keyPath'] for e in reg_events}
vals = {e['valueName'] for e in reg_events if e['valueName'] is not None}
assert any('TimeZoneInformation' in k for k in keys), f'Missing TimeZoneInformation in {keys}'
assert any('Time Zones\\UTC' in k for k in keys), f'Missing Time Zones\\UTC in {keys}'
assert 'TimeZoneKeyName' in vals and 'Std' in vals, f'Missing expected value names in {vals}'
assert 'ProductName' not in vals, f'PRIVACY VIOLATION: non-whitelisted ProductName leaked! {vals}'
assert all(('TimeZoneInformation' in k or 'Time Zones' in k) for k in keys), f'Non-whitelisted key leaked: {keys}'
print(f'[PASS] C03: --trace-registry captured {len(reg_events)} whitelisted events (keys={sorted(keys)}, vals={sorted(vals)}), 0 non-whitelisted leaks')

# 5. C04: Controlled child-process propagation (--propagate-children)
r_child = out_dir / 'c04-child.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', oracle_v06, '--end-target', '--capture-from-startup', '--trace-registry', '--propagate-children', '--duration-ms', '4000', '--json', '--output', r_child, '--', 'child'])
assert rc == 0, f'C04 child failed rc={rc}: {err}'
validate_report(r_child)
d_child = load_json(r_child)
bo = d_child['behavioralObservation']
assert bo['status'] == 'complete', f'C04 status={bo["status"]}'
assert bo['childPropagation']['requested'] is True and bo['childPropagation']['succeeded'] >= 1, f'childProp={bo["childPropagation"]}'
assert len(bo['processes']) >= 2, f'Expected >=2 tracked processes, got {len(bo["processes"])}'
root_pid = bo['process']['pid']
child_pids = {p['pid'] for p in bo['processes'] if p['role'] == 'child'}
assert len(child_pids) >= 1
event_pids = {e['pid'] for e in bo['events']}
reg_pids = {e['pid'] for e in bo['registryEvents']}
assert root_pid in event_pids, f'Root PID missing from API events: {event_pids}'
assert any(cp in event_pids for cp in child_pids), f'Child PID missing from API events: {event_pids} vs {child_pids}'
assert any(cp in reg_pids for cp in child_pids), f'Child PID missing from Registry events: {reg_pids} vs {child_pids}'
print(f'[PASS] C04: --propagate-children captured root({root_pid}) + child({sorted(child_pids)}) API & registry events, status=complete')

# 6. C05: x86 (WoW64) live behavioral instrumentation
assert oracle_x86.is_file(), f'Missing x86 oracle: {oracle_x86}'
r_x86 = out_dir / 'c05-x86-wow64.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', oracle_x86, '--end-target', '--capture-from-startup', '--trace-registry', '--duration-ms', '2500', '--json', '--output', r_x86, '--', 'x86'])
assert rc == 0, f'C05 x86 failed rc={rc}: {err}'
validate_report(r_x86)
d_x86 = load_json(r_x86)
bo = d_x86['behavioralObservation']
assert bo['status'] == 'complete', f'C05 x86 status={bo["status"]}'
assert bo['backend']['architecture'] == 'x86' and bo['process']['architecture'] == 'x86'
assert len(bo['events']) >= 3 and len(bo['registryEvents']) >= 4
x86_callers = {e['callerModule']['name'].lower() for e in bo['events'] if e['callerModule']['status'] == 'resolved'}
assert 'v06_oracle_x86.exe' in x86_callers, f'x86 callerModule not resolved: {x86_callers}'
print(f'[PASS] C05: x86 (WoW64) behavioral observation complete (events={len(bo["events"])}, regEvents={len(bo["registryEvents"])}, callers={sorted(x86_callers)})')

# 7. Interactive user_stop + Ordinary Windows x64 target (w32tm.exe /tz)
r_int = out_dir / 'v05-interactive.json'
proc = subprocess.Popen(
    [str(analyzer), 'run', '--exe', str(oracle_v05), '--end-target', '--interactive', '--duration-ms', '15000', '--json', '--output', str(r_int), '--', 'idle'],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
)
time.sleep(0.5)
proc.send_signal(signal.CTRL_BREAK_EVENT)
out, err = proc.communicate(timeout=15)
assert proc.returncode == 0, f'interactive failed rc={proc.returncode}: {err}'
validate_report(r_int)
assert load_json(r_int)['behavioralObservation']['window']['closeReason'] == 'user_stop'
print('[PASS] V05-Interactive (Rev8): CTRL_BREAK closed cleanly with closeReason=user_stop')

r_ping = out_dir / 'v05-ping.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', r'C:\Windows\System32\ping.exe', '--end-target', '--duration-ms', '800', '--json', '--output', r_ping, '--', '127.0.0.1', '-n', '2'])
assert rc == 0, f'ping failed rc={rc}: {err}'
validate_report(r_ping)
assert load_json(r_ping)['behavioralObservation']['status'] == 'complete'

r_w32tm = out_dir / 'v05-w32tm.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', r'C:\Windows\System32\w32tm.exe', '--end-target', '--capture-from-startup', '--duration-ms', '2000', '--json', '--output', r_w32tm, '--', '/tz'])
assert rc in (0, 7), f'w32tm failed rc={rc}: {err}'
validate_report(r_w32tm)
w32 = load_json(r_w32tm)
assert w32['behavioralObservation']['status'] == 'complete' and len(w32['behavioralObservation']['events']) >= 1
print('[PASS] V05-Ordinary (Rev8): ping.exe complete + w32tm.exe /tz live startup capture complete')

print('\nALL V0.6 LIVE ACCEPTANCE TESTS PASSED!')
