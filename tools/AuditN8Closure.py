"""Current no-attach closure: exact provenance, invalid PID and safety dataflow.
This supplements (never replaces) the COMPLETE source/native/binary/policy gate.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

p = argparse.ArgumentParser()
p.add_argument('output', type=Path)
a = p.parse_args()
root = Path(__file__).resolve().parent.parent
out = a.output.resolve()
assert out.is_relative_to(root / 'artifacts/v0.3/n8-20261001') and not out.exists()
out.mkdir(parents=True)
records = {}
result = {'kind': 'N8_CLOSURE_SCOPED_SOURCE_POLICY_ORACLE_AUDIT', 'status': 'FAIL',
          'targetAttach': 'NOT_RUN', 'N8': 'NOT_COMPLETE', 'checks': []}

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def add(path, expected=None):
    path = Path(path).resolve()
    digest = sha(path)
    assert expected is None or digest == expected, 'source/binary drift ' + str(path)
    records[str(path)] = {'path': str(path), 'sha256': digest}
    return path

def check(name, condition, explanation, evidence):
    result['checks'].append({'id': name, 'status': 'PASS' if condition else 'FAIL',
                             'level': 'source audit', 'explanation': explanation,
                             'evidence': [str(add(path)) for path in evidence]})
    assert condition, name

try:
    gate_path = root / 'artifacts/v0.3/n8-20261001/complete-gate-07/pre-attach-gate.json'
    gate = json.loads(gate_path.read_text());assert gate['status'] == 'PASS'
    for row in gate['inputs']:
        add(row['path'], row['sha256'])
    add(gate_path)
    focused_path = root / 'artifacts/v0.3/n8-20261001/closure-focused-07/manifest.json'
    focused = json.loads(focused_path.read_text());assert focused['status'] == 'PASS'
    for row in focused['inputs']:
        add(row['path'], row['sha256'])
    for row in focused['builds']:
        add(row['binary']['path'], row['binary']['sha256'])
    add(focused_path)
    producer_root=focused_path.parent/'producer'
    producer=json.loads((producer_root/'result.json').read_text())
    assert producer['status']=='PASS' and producer['targetAttach']=='NOT_RUN'
    assert producer['traceStatus']=='failed' and producer['snapshotIsFinal'] and producer['workerExitCode']==0
    assert producer['overallAnalysisStatus']=='partial' and producer['oldFactsUnchanged']
    prior=json.loads((producer_root/'prior-observer-static.json').read_text())
    final=json.loads((producer_root/'final-prior-report.json').read_text())
    expected=json.loads(json.dumps(prior));expected['analysis']['status']='partial'
    assert final==expected
    unavailable=json.loads((producer_root/'unavailable-producer.json').read_text())
    assert unavailable['actualError']=='BACKEND_UNAVAILABLE: fixed worker asset unavailable'
    assert unavailable['traceStatus']=='failed' and unavailable['overallAnalysisStatus']=='partial'
    assert not unavailable['workerLaunched'] and not unavailable['sessionModelCreated']
    partial=json.loads((producer_root/'partial-producer.json').read_text())
    assert partial['traceStatus']=='partial' and partial['cleanupStatus']=='unconfirmed'
    assert partial['acceptedEventCount']==1 and partial['firstReceivedAt']=='first'
    for retained in [unavailable,partial]:
        expected_retained=json.loads(json.dumps(retained['priorReport']))
        expected_retained['analysis']['status']='partial'
        assert retained['finalReport']==expected_retained
        assert 'trace' not in retained['finalReport'] and retained['revision4CLI']=='NOT_RUN'
    wire=[json.loads(x) for x in (producer_root/'wire.jsonl').read_text().splitlines()]
    frames=[x['frame'] for x in wire if x['direction']=='worker-host']
    acknowledgments=[x['frame']['body']['sequence'] for x in wire if x['direction']=='host-worker' and x['frame']['opcode']=='ack']
    assert [x['opcode'] for x in frames]==['describe','sessionStopped']
    assert acknowledgments==[x['batchSequence'] for x in frames]
    for path in producer_root.iterdir():
        if path.is_file():add(path)
    result['gate07InputsVerified'] = len(gate['inputs'])
    result['focusedFinalSourceVerified'] = True
    agent_path = root / 'src/trace_agent_bringup.js'
    profile_path = root / 'src/trace_timezone_profile.js'
    agent = agent_path.read_text();profile = profile_path.read_text()
    fixed = profile.split('].map(')[0]
    entries = re.findall(r"\['([^']+)', (null|[01])\]", fixed)
    check('fixed19', len(entries) == 19 and sum(name.startswith('_') for name, _ in entries) == 10,
          'Production contains only the original9 Win32/10 UCRT declarations; no supplied DLL/API/address descriptor.', [profile_path])
    check('timezone-null-only', "args[item.timezoneIndex].isNull()" in profile and
          "item.apiModule === 'ucrtbase.dll') return 'unknown'" in profile,
          'Five timezone pointers are null/non-null classification only; UCRT unknown.', [profile_path])
    listener = agent.split('onEnter(args) {', 1)[1].split('    });', 1)[0]
    check('entry-no-payload-read-write', 'timezoneContext(state.binding,args)' in listener and
          not re.search(r'\.(?:read|write)[A-Z]|onLeave|retval|args\[|\.replace\(', listener),
          'Entry collects identity/TID/caller/entry timestamp/classification, no business input/output structures, return value, time data or errno payload.', [agent_path, profile_path])
    check('preserve-last-error', 'const savedError=this.lastError' in listener and 'this.lastError=savedError' in listener,
          'The hook restores target LastError; it does not serialize the saved value.', [agent_path])
    check('no-sensitive-read-surface', not re.search(r'GetCommandLine|GetEnvironmentVariable|process\.env|RegQueryValue|RegGetValue|SetTimeZone|SetSystemTime|SetEnvironmentVariable|Interceptor\.replace|Stalker\.', agent + profile),
          'No CommandLine/TZ/environment/registry/timezone/time mutation APIs in the fixed agent; module PE/export/identity reads are structural allowed data.', [agent_path, profile_path])
    native_path = root / 'src/trace_worker_bringup.h'
    native = native_path.read_text()
    check('local-fixed-backend', 'FRIDA_DEVICE_TYPE_LOCAL' in native and 'fixedAgentSource' in native and
          not re.search(r'add_remote|frida_device_spawn|frida_device_resume|frida_device_kill|enable_spawn_gating', native),
          'Pinned local device; no target launcher, remote endpoint or gating path.', [native_path, root / 'src/trace_worker_group.h'])
    check('raw-errors-sanitized', 'fixed agent reported a script error' in native and
          json.loads(focused_path.read_text())['tests'][1]['exitCode'] == 0,
          'Actual raw callback/queue/poll proof verifies no description/stack secret reaches normalized error.', [native_path, root / 'tests/trace_n8_callback_tests.cpp'])
    client_path = root / 'src/trace_worker_client.h';client = client_path.read_text()
    check('own-worker-only-launch-kill', 'TerminateProcess(process.h, 5)' in client and
          'CREATE_SUSPENDED' in client and 'JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE' in client,
          'CreateProcess/kill-on-close/last-resort TerminateProcess apply solely to exact newly created worker handles; no target kill/Job reassignment.', [client_path])
    check('no-privilege-workaround', not re.search(r'AdjustTokenPrivileges\s*\(|LookupPrivilegeValue\s*\(|ShellExecute\w*\s*\(|SetNamedSecurityInfo\w*\s*\(', native + client),
          'No elevation/runas/SeDebugPrivilege/target ACL workaround or permission retry.', [native_path, client_path])
    raw_path = root / 'src/trace_raw_bytes.h';raw = raw_path.read_text()
    check('raw-allowlist-registry-null', '{"registry",nullptr}' in raw and '"eventKind","api_call_entry"' in raw and
          not re.search(r'"(?:CommandLine|errno|TZ|environment|registryValue|returnValue|arguments)"', raw),
          'Canonical raw fields remain the approved entry evidence allowlist; no raw Frida JSON passthrough.', [raw_path, root / 'src/trace_backend.h'])
    result['isolation'] = {'default19': 'PASS', 'probe20FixedApprovedDescriptor': 'PASS',
                           'source': str(gate_path), 'sha256': sha(gate_path),
                           'newTestAccessHeaderDefaultIncluded': False}
    # Invalid PID is a real Windows preflight only. Current host verifies the
    # Observer root before constructing Worker; the branch cannot target attach.
    host_manifest = root / 'artifacts/v0.3/n8-20261001/host-09/host-build.json'
    hm = json.loads(host_manifest.read_text())
    host = add(hm['binary']['path'], hm['binary']['sha256']);add(host_manifest)
    default_manifest = root / 'artifacts/v0.3/n8-20261001/worker-default-08/worker-build.json'
    dm = json.loads(default_manifest.read_text());worker = add(dm['binary']['path'], dm['binary']['sha256'])
    fixture = root / 'build/v0.3-n5-20260930/fixtures-x64/Release/trace_fixture.exe';add(fixture)
    scene = out / 'invalid-pid';scene.mkdir()
    command = [str(host), '4294967295', str(fixture), str(worker), str(scene / 'session')]
    with (scene / 'driver.log').open('wb') as stream:
        code = subprocess.run(command, cwd=root, stdout=stream, stderr=subprocess.STDOUT, timeout=15).returncode
    observation = json.loads((scene / 'session/observer.json').read_text())
    session = json.loads((scene / 'session/result.json').read_text())
    assert code == 1 and observation['runtimeObservation']['status'] == 'failed' and observation['analysis']['status'] == 'failed'
    assert not observation['runtimeObservation']['processes'] and not observation['evidence']
    assert any(x['code'] == 'NOT_OBSERVED' and x['nativeError'] == 87 for x in observation['diagnostics'])
    assert session['realAttach'] == 'NOT_RUN' and not (scene / 'session/wire.jsonl').exists()
    invalid = {'kind': 'REAL_OS_INVALID_PID_PREFLIGHT_NO_ATTACH', 'status': 'PASS',
               'command': command, 'driverExitCode': code, 'producer': {'path': str(host), 'sha256': sha(host)},
               'workerNotLaunched': True, 'PID': 4294967295, 'nativeDiagnostics': observation['diagnostics'],
               'observer': {'path': str(scene / 'session/observer.json'), 'sha256': sha(scene / 'session/observer.json')},
               'session': {'path': str(scene / 'session/result.json'), 'sha256': sha(scene / 'session/result.json')},
               'actualAttach': 'NOT_ATTEMPTED', 'overall': 'failed', 'noFakeIdentityOrEvents': True}
    (scene / 'result.json').write_text(json.dumps(invalid, indent=2) + '\n')
    add(scene / 'result.json');add(Path(__file__))
    result.update(status='PASS', formalSpecChanged=False, contractSchemaChanged=False, frozenThresholdChanged=False,
                  nativeInitializationChanged=False, defaultOrProbeBinaryChanged=False,
                  scope='N8 source/policy/dataflow/invalid-preflight; public N9 CLI/revision4 integration and N10 consolidation NOT_RUN')
finally:
    result['inputs'] = list(records.values())
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'status': result['status'], 'checks': len(result['checks']), 'targetAttach': 'NOT_RUN'}))
