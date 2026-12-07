import json, pathlib, subprocess, sys

bin_dir = pathlib.Path(sys.argv[1]).resolve()
x86_dir = pathlib.Path(sys.argv[2]).resolve()
out_dir = pathlib.Path(sys.argv[3]).resolve()
out_dir.mkdir(parents=True, exist_ok=True)

analyzer = bin_dir / 'analyzer.exe'
validator = bin_dir / 'trace_report_validate.exe'
oracle_v06 = bin_dir / 'v06_oracle_fixture.exe'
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

# 1. Verify --version reports 1.1.1 / rev 11 / 1.1-r2
rc, out, err = run_cmd([analyzer, '--version'])
assert rc == 0 and '1.1.1' in out and 'revision 11' in out and '1.1-r2' in out, f'Unexpected --version: {out} {err}'
print('[PASS] V11-01: analyzer --version reports 1.1.1 / schema 1 revision 11 / rules 1.1-r2')

# 2. Historical rev6 backward compatibility
validate_report(repo_root / 'tests/data/wp_c_basis_report.json')
print('[PASS] V11-02: Historical rev6 report passes rev11 trace_report_validate')

# 3. Static analyze produces rev11 + 1.1.1 + 1.1-r2
r_static = out_dir / 'v11-analyze.json'
rc, _, err = run_cmd([analyzer, 'analyze', oracle_v06, '--json', '--output', r_static])
assert rc == 0, f'analyze failed: {err}'
validate_report(r_static)
aj = load_json(r_static)
assert aj['schemaRevision'] == 11 and aj['analyzerVersion'] == '1.1.1' and aj['rulesetVersion'] == '1.1-r2'
assert aj['behavioralObservation']['profile']['id'] == 'v11-win32-tz-6'
assert 'GetDynamicTimeZoneInformationEffectiveYears' in aj['behavioralObservation']['profile']['apis']
assert aj['behavioralObservation']['attachedCoreApis'] == []
assert aj['behavioralObservation']['childPropagation']['maxProcesses'] == 64
assert 'skipReasons' in aj['behavioralObservation']['childPropagation']
print('[PASS] V11-03: Rev11 static report & schema metadata verified')

# 4. Behavioral run with --trace-registry + --extended-runtime-apis verifies all 12 core APIs attached (incl. EffectiveYears) & rev11 fields
r_run = out_dir / 'v11-crt-run.json'
rc, _, err = run_cmd([analyzer, 'run', '--exe', crt_v10, '--end-target', '--capture-from-startup', '--trace-registry', '--extended-runtime-apis', '--duration-ms', '2500', '--json', '--output', r_run])
assert rc == 0, f'v11 run failed: {err}'
validate_report(r_run)
rj = load_json(r_run)
assert 'KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE' in rj['limitations']
assert rj['behavioralObservation']['status'] == 'complete'
assert len(rj['behavioralObservation']['profile']['apis']) == 12
assert len(rj['behavioralObservation']['attachedCoreApis']) == 12
assert 'GetDynamicTimeZoneInformationEffectiveYears' in rj['behavioralObservation']['attachedCoreApis']
assert len(rj['behavioralObservation']['profile']['extendedApis']) == 9
assert len(rj['behavioralObservation']['profile']['registryApis']) == 9
print('[PASS] V11-04: Rev11 behavioral run (12/12 attached core incl. EffectiveYears + 9 ext + 9 reg APIs) verified')

# 5. Cross-revision diff (historical rev6 -> rev11) & static self-diff hasBehavioralChanges == False
r_diff = out_dir / 'v11-cross-rev-diff.json'
rc, _, err = run_cmd([analyzer, 'diff', repo_root / 'tests/data/wp_c_basis_report.json', r_run, '--json', '--output', r_diff])
assert rc == 0, f'cross-rev diff failed: {err}'
dj = load_json(r_diff)
assert dj['before']['schemaRevision'] == 6 and dj['after']['schemaRevision'] == 11
r_sdiff = out_dir / 'v11-static-self-diff.json'
rc, _, err = run_cmd([analyzer, 'diff', r_static, r_static, '--json', '--output', r_sdiff])
assert rc == 0, f'static self-diff failed: {err}'
sdj = load_json(r_sdiff)
assert sdj['summary']['hasBehavioralChanges'] is False and sdj['summary']['hasRecommendationChanges'] is False
print('[PASS] V11-05: Cross-revision diff (rev6 -> rev11) & static-only diff semantics verified')

print('\nALL V1.1 LIVE ACCEPTANCE TESTS PASSED!')
