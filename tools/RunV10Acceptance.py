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
crt_v10 = bin_dir / 'v10_crt_fixture.exe'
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

# 1. D06: Offline validator backward compatibility (rev6 sample)
validate_report(repo_root / 'tests/data/wp_c_basis_report.json')
print('[PASS] D06a: Historical rev6 report passes trace_report_validate')

# 2. D03: Static analyze with --format markdown and --format html export
md_out = out_dir / 'd03-analyze.md'
html_out = out_dir / 'd03-analyze.html'
json_out = out_dir / 'd03-analyze.json'
rc, _, err = run_cmd([analyzer, 'analyze', oracle_v06, '--json', '--output', json_out])
assert rc == 0, f'analyze json failed: {err}'
validate_report(json_out)
aj = load_json(json_out)
assert (aj['schemaRevision'], aj['analyzerVersion'], aj['rulesetVersion']) in (
    (9, '1.0.0', '1.0-r1'),
    (10, '1.1.0', '1.1-r1'),
    (11, '1.1.1', '1.1-r2'),
), f"Unexpected version tuple: {aj['schemaRevision']} {aj['analyzerVersion']} {aj['rulesetVersion']}"

rc, _, err = run_cmd([analyzer, 'analyze', oracle_v06, '--format', 'markdown', '--output', md_out])
assert rc == 0 and '# Analyzer Report' in md_out.read_text(encoding='utf-8')
rc, _, err = run_cmd([analyzer, 'analyze', oracle_v06, '--format', 'html', '--output', html_out])
html_text = html_out.read_text(encoding='utf-8')
assert rc == 0 and '<!DOCTYPE html>' in html_text and '<script' not in html_text
print('[PASS] D03: Rev9 JSON + Markdown + standalone offline HTML report export verified')

# 3. D02: --extended-runtime-apis live capture (_tzset + _localtime64_s + GetLocalTime + crt_tz_env_override recommendation)
r_crt = out_dir / 'd02-crt-ext.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', crt_v10, '--end-target', '--capture-from-startup', '--extended-runtime-apis', '--duration-ms', '2500', '--json', '--output', r_crt])
assert rc == 0, f'D02 CRT failed rc={rc}: {err}'
validate_report(r_crt)
d_crt = load_json(r_crt)
bo = d_crt['behavioralObservation']
assert bo['status'] == 'complete'
assert bo['extendedApis']['requested'] is True and len(bo['extendedApis']['attachedApis']) >= 2, f'ext={bo["extendedApis"]}'
obs_apis = {e['api'] for e in bo['events']}
assert '_tzset' in obs_apis or '_localtime64_s' in obs_apis, f'Expected CRT APIs in {obs_apis}'
rec_ids = {r['adapterId'] for r in d_crt['recommendedAdapters']}
assert 'crt_tz_env_override' in rec_ids and 'win32_tz_api_hook' in rec_ids, f'recs={rec_ids}'
print(f'[PASS] D02: --extended-runtime-apis captured {sorted(obs_apis)}, attached={bo["extendedApis"]["attachedApis"]}, recs={sorted(rec_ids)}')

# 4. D01 + D05: Child propagation + registry whitelist + recommendations + processModel
r_child = out_dir / 'd01-child-reg.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', oracle_v06, '--end-target', '--capture-from-startup', '--trace-registry', '--propagate-children', '--duration-ms', '4000', '--json', '--output', r_child, '--', 'child'])
assert rc == 0, f'D01 child failed rc={rc}: {err}'
validate_report(r_child)
d_child = load_json(r_child)
assert d_child['behavioralObservation']['status'] == 'complete'
assert d_child['processModel']['type'] == 'multi_process_observed' and d_child['processModel']['observedProcessCount'] >= 2
child_recs = {r['adapterId'] for r in d_child['recommendedAdapters']}
assert {'win32_tz_api_hook', 'win32_tz_registry_redirect', 'multi_process_propagation_required'}.issubset(child_recs), f'child_recs={child_recs}'
reg_vals = {e['valueName'] for e in d_child['behavioralObservation']['registryEvents'] if e['valueName']}
assert 'ProductName' not in reg_vals, f'Non-whitelisted value leaked: {reg_vals}'
print(f'[PASS] D01a: Multi-process + registry recommendations verified: {sorted(child_recs)}')

# 5. D01b + D05: x86 (WoW64) live capture + wow64_x86_adapter_required recommendation
r_x86 = out_dir / 'd01-x86-wow64.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', oracle_x86, '--end-target', '--capture-from-startup', '--trace-registry', '--duration-ms', '2500', '--json', '--output', r_x86, '--', 'x86'])
assert rc == 0, f'D01b x86 failed rc={rc}: {err}'
validate_report(r_x86)
d_x86 = load_json(r_x86)
assert d_x86['behavioralObservation']['status'] == 'complete'
assert d_x86['behavioralObservation']['backend']['architecture'] == 'x86'
x86_recs = {r['adapterId'] for r in d_x86['recommendedAdapters']}
assert {'win32_tz_api_hook', 'win32_tz_registry_redirect', 'wow64_x86_adapter_required'}.issubset(x86_recs), f'x86_recs={x86_recs}'
print(f'[PASS] D01b: x86 WoW64 behavioral capture + recommendations verified: {sorted(x86_recs)}')

# 6. D04: analyzer diff comparing single-process CRT report vs multi-process+registry report
diff_json = out_dir / 'd04-diff.json'
diff_md = out_dir / 'd04-diff.md'
rc, _, err = run_cmd([analyzer, 'diff', r_crt, r_child, '--json', '--output', diff_json])
assert rc == 0, f'D04 diff json failed rc={rc}: {err}'
dj = load_json(diff_json)
assert dj['summary']['hasBehavioralChanges'] is True
assert 'multi_process_propagation_required' in dj['recommendationChanges']['addedAdapters']
assert 'win32_tz_registry_redirect' in dj['recommendationChanges']['addedAdapters']
rc, _, err = run_cmd([analyzer, 'diff', r_crt, r_child, '--format', 'markdown', '--output', diff_md])
assert rc == 0 and '# Analyzer Report Diff' in diff_md.read_text(encoding='utf-8')
print('[PASS] D04: analyzer diff (JSON + Markdown) accurately reported behavioral & recommendation deltas')

# 7. D05: V0.5 10-API + callerModule + interactive + w32tm + modern Rev9 baseline reuse
go_n = 'Local\\v10_go_' + uuid.uuid4().hex
end_n = 'Local\\v10_end_' + uuid.uuid4().hex
h_go = k32.CreateEventW(None, True, False, go_n)
h_end = k32.CreateEventW(None, True, False, end_n)
r_all = out_dir / 'd05-all10.json'
log_all = out_dir / 'd05-all10.log'
proc_all = subprocess.Popen(
    [str(analyzer), 'run', '--exe', str(oracle_v05), '--end-target', '--duration-ms', '2500', '--verbose', '--json', '--output', str(r_all), '--', 'all10', go_n, end_n, str(log_all)],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1
)
def pump_all():
    for line in proc_all.stderr:
        try:
            msg = json.loads(line)
            if msg.get('phase') == 'open': k32.SetEvent(h_go)
            elif msg.get('phase') == 'close': k32.SetEvent(h_end)
        except Exception:
            pass
t_all = threading.Thread(target=pump_all); t_all.start()
proc_all.stdout.read(); proc_all.wait(timeout=30); t_all.join()
k32.CloseHandle(h_go); k32.CloseHandle(h_end)
assert proc_all.returncode == 0
validate_report(r_all)
d_all = load_json(r_all)
assert d_all['behavioralObservation']['status'] == 'complete' and len(d_all['behavioralObservation']['events']) == 17
callers = {e['callerModule']['name'].lower() for e in d_all['behavioralObservation']['events'] if e['callerModule']['status'] == 'resolved'}
assert 'v05_oracle_fixture.exe' in callers and 'v05_caller_dll.dll' in callers
print(f'[PASS] D05a: 10/10 APIs + late-loaded DLL callerModule verified: {sorted(callers)}')

r_int = out_dir / 'd05-interactive.json'
proc_i = subprocess.Popen(
    [str(analyzer), 'run', '--exe', str(oracle_v05), '--end-target', '--interactive', '--duration-ms', '15000', '--json', '--output', str(r_int), '--', 'idle'],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
)
time.sleep(0.5)
proc_i.send_signal(signal.CTRL_BREAK_EVENT)
proc_i.communicate(timeout=15)
assert proc_i.returncode == 0
validate_report(r_int)
assert load_json(r_int)['behavioralObservation']['window']['closeReason'] == 'user_stop'

r_w32 = out_dir / 'd05-w32tm.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', r'C:\Windows\System32\w32tm.exe', '--end-target', '--capture-from-startup', '--duration-ms', '2000', '--json', '--output', r_w32, '--', '/tz'])
assert rc in (0, 7), f'w32tm failed rc={rc}: {err}'
validate_report(r_w32)
assert load_json(r_w32)['behavioralObservation']['status'] == 'complete'
print('[PASS] D05b: Interactive CTRL_BREAK + ordinary Windows w32tm.exe /tz verified')

print('\nALL V1.0 LIVE ACCEPTANCE TESTS PASSED!')
