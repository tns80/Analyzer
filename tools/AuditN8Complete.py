"""Fresh complete admission gate for current N8 default/probe assets; no attach."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET

parser = argparse.ArgumentParser()
parser.add_argument('evidence', type=Path)
parser.add_argument('--regression', default='09')
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent
out = args.evidence.resolve()
audit = out / 'complete-audit-01'; audit.mkdir(exist_ok=False)
layout = root / 'build/v0.3/n8-20261001/real-assets-01'; layout.mkdir(exist_ok=False)
records = {}
gate = {'kind': 'N8_CURRENT_COMPLETE_PRE_ATTACH_GATE', 'status': 'FAIL',
        'completeness': 'INCOMPLETE', 'realAttach': 'NOT_RUN', 'N8': 'NOT_COMPLETE',
        'N9+': 'NOT_STARTED', 'basis': 'V03-S1.2 + N5-AMEND-A/B-20260930',
        'historicalRegression07': 'FAIL_RETAINED_UNRESOLVED_HISTORICAL_TRANSIENT',
        'rootCauseHistoricalPartial': 'UNKNOWN', 'historicalPreparationRoot': 'UNKNOWN',
        'legacySystemUcrtLifecycle': 'BLOCKED_HISTORICAL_FAIL_RETAINED', 'inputs': []}


def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def read(path): return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def add(path, expected=None):
    path = Path(path).resolve(); digest = sha(path)
    assert expected is None or expected == digest, 'changed input ' + str(path)
    records[str(path)] = {'path': str(path), 'sha256': digest}
def run(command, log, timeout=120):
    with log.open('wb') as stream:
        code = subprocess.run(command, cwd=root, stdout=stream, stderr=subprocess.STDOUT, timeout=timeout).returncode
    add(log); assert code == 0, 'failed command ' + str(log)
def copy_locked(source, target, expected):
    add(source, expected); target.parent.mkdir(parents=True, exist_ok=True)
    assert not target.exists(); shutil.copyfile(source, target); add(target, expected)


try:
    stage_path = out / 'stage-audit-04/result.json'; stage = read(stage_path)
    assert stage['status'] == 'PASS' and stage['regressionGroups'] == 14
    assert stage['reusedNativeRecords'] == 172 and stage['nativeNoTarget'] == 'PASS'
    for item in stage['inputs']: add(item['path'], item['sha256'])
    add(stage_path)
    for relative in ['src/runtime.cpp', 'tests/runtime_tests.cpp', 'REPORT_CONTRACT.md',
                     'V0.3_REPORT_CONTRACT_PROPOSAL.md']:
        original = subprocess.check_output(['git', 'show', '1f43f90:' + relative], cwd=root)
        add(root / relative, hashlib.sha256(original).hexdigest())
    approval_path = root / 'artifacts/v0.3/n5-amend-ab-20260930/approval.json'
    approval = read(approval_path); assert approval['amendmentId'] == 'N5-AMEND-A/B-20260930'
    add(approval_path)
    for name, key in [('proposal.md', 'proposalSHA256'), ('proposed.diff', 'proposedDiffSHA256')]:
        add(root / 'artifacts/v0.3/n5-local-requirement-review-20260930' / name, approval[key])
    # Current source regression, persistence, actual pump and real native context.
    pump_path = out / 'pump-proof-06/manifest.json'; pump = read(pump_path)
    assert pump['status'] == 'PASS' and len(pump['tests']) == 10
    for item in pump['inputs']: add(item['path'], item['sha256'])
    for item in pump['builds']: add(item['binary']['path'], item['binary']['sha256'])
    add(pump_path)
    runtime_evidence = out / ('regression' + args.regression) / 'runtime-unit'
    for path in runtime_evidence.glob('*/closure.json'):
        closure = read(path); assert closure['status'] == 'PASS' and not closure['unexpectedPartial']
        add(path)
        result = read(path.parent / 'run-01/result.json')
        add(result['binaryPath'], result['binarySHA256']); add(path.parent / 'run-01/result.json')
        add(path.parent / 'run-01/observer-raw.jsonl', result['observerRawSHA256'])
    assert len(list(runtime_evidence.glob('*/closure.json'))) >= 2
    tests = ET.parse(out / ('regression-' + args.regression + '.xml')).getroot().findall('.//testcase')
    assert len(tests) == 14 and all(t.find('failure') is None and t.find('error') is None for t in tests)
    core = root / 'build/v0.3-n5-20260930/analyzer'
    for target in ['analyzer', 'analyzer_core', 'analyzer_test_core', 'runtime_unit_diagnostic', 'trace_group_host']:
        project = core / (target + '.vcxproj'); add(project)
        for path in (core / (target + '.dir/Release')).glob('*.tlog/*.command.1.tlog'): add(path)
    generated = core / 'runtime_diagnostic_impl.cpp'
    add(generated)
    sys.path.insert(0, str(root / 'tools'))
    from GenerateRuntimeDiagnostics import generate
    generated_check = audit / 'runtime_diagnostic_impl.cpp'
    generate(root / 'src/runtime.cpp', generated_check)
    assert generated.read_bytes() == generated_check.read_bytes(); add(generated_check)
    # Current native assets; each variant has its own policy/Job proof.
    binaries = []
    default_script = (root / 'src/trace_timezone_profile.js').read_text() + '\n' + (root / 'src/trace_agent_bringup.js').read_text()
    for variant, destination in [('worker-default-08', 'worker'), ('probe-worker-08', 'probe-worker')]:
        manifest_path = out / variant / 'worker-build.json'; manifest = read(manifest_path)
        assert manifest['exitCode'] == 0
        for item in manifest['inputs'] + [manifest['binary']]: add(item['path'], item['sha256'])
        add(manifest_path); binary = Path(manifest['binary']['path']); binaries.append(binary)
        script = binary.parent / 'trace_agent_compiled.js'; add(script)
        expected = default_script if destination == 'worker' else (root / 'tests/trace_lifecycle_profile.js').read_text() + '\n' + default_script
        assert script.read_text() == expected
        assert '/DANALYZER_N7_INTERNAL_PROGRESS' not in manifest['command']
        assert '/DANALYZER_N8_RAW_PIPE_PROOF' not in manifest['command']
        assert ('/DANALYZER_TRACE_LIFECYCLE_FIXTURE' in manifest['command']) == (destination == 'probe-worker')
        for marker in [b'RAW_NOT_NORMALIZED', b'unitNativeClosed', b'INTERNAL_DIAGNOSTIC_NOT_ACCEPTANCE',
                       'n7-internal-'.encode('utf-16-le'), b'RUNTIME_DIAGNOSTIC_START', b'N7_TEST_ONLY_CHILD_DENIAL']:
            assert marker not in binary.read_bytes()
        for marker in [b'AnalyzerN5LifecycleProbe', b'analyzer-n5-lifecycle-probe.dll', b'N5_TEST_ONLY_LIFECYCLE']:
            assert (marker in binary.read_bytes()) == (destination == 'probe-worker')
        policy_path = audit / (destination + '-policy.json')
        run([sys.executable, str(root / 'tests/trace_worker_policy.py'), str(binary), str(policy_path), '--bringup'],
            audit / (destination + '-policy.log'))
        policy = read(policy_path); assert policy['sha256'] == manifest['binary']['sha256'] and len(policy['results']) == 7
        assert all(item['status'] == 'PASS' and item['startup']['ownJobVerifiedBeforeResume']
                   and item['startup']['killOnCloseConfigured'] and item['startup']['resumePreviousCount'] == 1
                   and item['startup']['inheritedHandleCount'] == 2 for item in policy['results']); add(policy_path)
        copy_locked(binary, layout / destination / binary.name, manifest['binary']['sha256'])
    host_path = out / 'host-09/host-build.json'; host = read(host_path); assert host['exitCode'] == 0
    for item in host['inputs'] + [host['binary']]: add(item['path'], item['sha256'])
    add(host_path); binaries.append(Path(host['binary']['path']))
    copy_locked(host['binary']['path'], layout / 'host-03/trace-bringup-host.exe', host['binary']['sha256'])
    # Reuse unchanged dual-architecture fixture binary provenance, never unknown artifacts.
    previous_path = root / 'artifacts/v0.3/n5-amend-ab-final-20260930/pre-attach-gate.json'
    previous = read(previous_path); assert previous['status'] == 'PASS'; add(previous_path)
    locked = {str(Path(item['path']).resolve()): item['sha256'] for item in previous['inputs']}
    for arch in ['x64', 'x86']:
        for name in ['trace_timezone_fixture.exe', 'trace_lifecycle_fixture.exe', 'analyzer-n5-lifecycle-probe.dll']:
            source = root / ('build/v0.3-n5-amend-ab-final-20260930/timezone-' + arch + '/Release') / name
            copy_locked(source, layout / ('timezone-' + arch) / 'Release' / name, locked[str(source)]); binaries.append(source)
        for name in ['trace_fixture.exe', 'trace_caller.dll', 'caller_a.dll', 'caller_b.dll']:
            source = root / ('build/v0.3-n5-20260930/fixtures-' + arch + '/Release') / name
            add(source, locked[str(source)]); binaries.append(source)
    for item in previous['inputs']:
        path = Path(item['path'])
        if 'timezone-fixture-project' in str(path) or path.name in ['trace_timezone_fixture.cpp', 'trace_lifecycle_fixture.cpp', 'trace_lifecycle_probe.cpp', 'trace_lifecycle_probe_x64.def', 'trace_lifecycle_probe_x86.def']:
            add(path, item['sha256'])
    pins = read(root / 'third_party/frida-policy/build-toolchain.json')
    dumpbin = Path(pins['MsvcDirectory']) / 'bin/Hostx64/x64/dumpbin.exe'; add(dumpbin)
    forbidden = re.compile(r'\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b')
    binaries += [core / 'Release/analyzer.exe', core / 'Release/trace_group_host.exe']
    for index, binary in enumerate(binaries):
        add(binary); data = binary.read_bytes(); pe = struct.unpack_from('<I', data, 60)[0]
        assert data[pe:pe+4] == b'PE\0\0' and struct.unpack_from('<H', data, pe+4)[0] in [0x8664, 0x14c]
        for mode in ['headers', 'imports', 'dependents']:
            log = audit / f'binary-{index}.{mode}.txt'; run([str(dumpbin), '/' + mode, str(binary)], log)
            if mode == 'imports': assert not forbidden.search(log.read_text(errors='replace'))
        if binary.name == 'analyzer-n5-lifecycle-probe.dll':
            assert struct.unpack_from('<I', data, pe+24+16)[0] == 0
            run([str(dumpbin), '/exports', str(binary)], audit / f'binary-{index}.exports.txt')
            assert 'AnalyzerN5LifecycleProbe' in (audit / f'binary-{index}.exports.txt').read_text(errors='replace')
    # Independent real Windows fixture load/unmap/reload and natural-exit oracles,
    # with no backend attach. This is not lifecycle trace acceptance.
    sys.path.insert(0, str(root / 'tests'))
    from trace_n8_fixture import HeldFixture
    for arch in ['x64', 'x86']:
        fixture = HeldFixture(layout / ('timezone-' + arch) / 'Release/trace_lifecycle_fixture.exe', audit / (arch + '-probe-oracle.jsonl'))
        try:
            ready = fixture.next(); assert not ready['initialProbeState']['namedPresent']
            for generation in [1, 2]:
                fixture.command('load'); assert fixture.next()['kind'] == 'loaded'
                fixture.command('call 1 1 a'); call = fixture.next()
                assert call['return'] == 0x4e354142 and call['lastError'] == 0x5a123456 and fixture.next()['actualCalls'] == 1
                fixture.command('unload'); unloaded = fixture.next()
                assert unloaded['freeLibrarySucceeded'] and not any(unloaded['moduleState'][key] for key in ['namedPresent', 'addressPresent', 'listed', 'oldImageMapped'])
            fixture.command('h'); assert fixture.next()['kind'] == 'heartbeat'
        finally:
            assert fixture.finish() == 0
        add(fixture.oracle); add(fixture.exit_path)
        assert fixture.exit_record['creationTimeTicks'] == ready['creationTimeTicks'] and fixture.exit_record['pid'] == ready['pid']
    for path in (out / 'current-closure-01').glob('*.json'): add(path)
    add(out / 'current-closure-01/source-review.md')
    for folder in ['src', 'tests', 'tools']:
        for path in (root / folder).glob('*'):
            if path.is_file() and path.suffix in ['.h', '.cpp', '.js', '.cjs', '.py', '.ps1']: add(path)
    add(root / 'CMakeLists.txt'); add(root / '.gitignore'); add(Path(__file__))
    gate.update(status='PASS', completeness='COMPLETE', realAssetsLayout=str(layout),
                currentRegressionGroups=14, nativeFocused='PASS', pumpFocused='PASS', workerPolicyCases=14,
                independentUnattachedUnloadOracle='PASS_X64_X86', defaultTestIsolation='PASS',
                sourceBinaryPolicyProvenance='PASS', nativeInitializationChanged=False, licensesNoticesChanged=False,
                safetySchemaSpecThresholdChanged=False,
                limits={'slots': 4, 'attemptMs': 2000, 'preparingMs': 10000, 'cleanupMs': 3000,
                        'maxTargets': 16, 'queueRecords': 256, 'queueBytes': 524288},
                permittedNextAction='small owned x64 smoke, then x86 only if x64 PASS; mandatory failure STOP')
finally:
    gate['inputs'] = list(records.values())
    (out / 'pre-attach-gate.json').write_text(json.dumps(gate, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'status': gate['status'], 'completeness': gate['completeness'], 'inputs': len(records), 'realAttach': 'NOT_RUN'}))
