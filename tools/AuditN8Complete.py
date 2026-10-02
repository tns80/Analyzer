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


def verify_agent_isolation(manifest, probe, project, read_bytes=None):
    """Verify the actual fixed builder recipe and its recorded binary inputs."""
    read_bytes = read_bytes or (lambda path: Path(path).read_bytes())
    digest = lambda data: hashlib.sha256(data).hexdigest()
    # Match the builder's read_text universal-newline semantics; every SHA
    # remains over the original bytes, including the generated CRLF header.
    text = lambda data: data.decode('utf-8').replace('\r\n', '\n').replace('\r', '\n')
    assert manifest['exitCode'] == 0
    assert manifest['nativeVariant'] == 'DEFAULT_OR_EXISTING_FIXED_TEST_VARIANT'
    inputs = {str(Path(item['path']).resolve()): item for item in manifest['inputs']}
    assert len(inputs) == len(manifest['inputs']), 'duplicate build input'
    def recorded(path):
        path = Path(path).resolve()
        assert str(path) in inputs, 'missing recorded input ' + str(path)
        data = read_bytes(path)
        assert digest(data) == inputs[str(path)]['sha256'], 'input hash mismatch ' + str(path)
        return data
    binary = Path(manifest['binary']['path']).resolve()
    profile_path = project / 'src/trace_timezone_profile.js'
    descriptor_path = project / 'tests/trace_lifecycle_profile.js'
    profile = text(recorded(profile_path))
    agent = text(recorded(project / 'src/trace_agent_bringup.js'))
    recorded(project / 'tools/BuildFridaWorker.py')
    pins = json.loads(recorded(project / 'third_party/frida-policy/build-toolchain.json').decode('utf-8-sig'))
    compiler = Path(pins['MsvcDirectory']) / 'bin/Hostx64/x64/cl.exe'
    assert Path(manifest['command'][0]).resolve() == compiler.resolve()
    recorded(compiler)
    analyzer_defines = [flag for flag in manifest['command'] if flag.startswith('/DANALYZER_')]
    assert analyzer_defines == ['/DANALYZER_N3B_BRINGUP'], 'unexpected native variant macro'
    assert '/I' + str(binary.parent) in manifest['command'], 'embedded include directory'
    assert '/Fe:' + str(binary) in manifest['command'], 'recorded link output'
    approved_path = project / 'artifacts/v0.3/n5-amend-ab-final-20260930/pre-attach-gate.json'
    approved = json.loads(read_bytes(approved_path).decode('utf-8-sig'))
    assert approved['status'] == 'PASS'
    approved_descriptor = next(item for item in approved['inputs']
                               if Path(item['path']).resolve() == descriptor_path.resolve())
    if probe:
        descriptor = recorded(descriptor_path)
        assert digest(descriptor) == approved_descriptor['sha256'], 'unapproved descriptor'
        expected = text(descriptor) + '\n' + profile + '\n' + agent
    else:
        assert str(descriptor_path.resolve()) not in inputs, 'probe input leaked into default'
        expected = profile + '\n' + agent
    script = recorded(binary.parent / 'trace_agent_compiled.js')
    assert script.decode('utf-8') == expected, 'fixed script recipe mismatch'
    header_bytes = recorded(binary.parent / 'trace_agent_embedded.h')
    header = text(header_bytes)
    chunks = re.findall(r'R"AGENT\((.*?)\)AGENT"', header, re.S)
    assert chunks and ''.join(chunks) == expected, 'embedded source mismatch'
    hashes = re.findall(r'inline constexpr const char\* fixedAgentHash = "([0-9a-f]{64})";', header)
    variants = re.findall(r'inline constexpr const char\* fixedAgentVariant = "([^"]+)";', header)
    variant = 'N5_TEST_ONLY_LIFECYCLE' if probe else 'TZ_CORE_1'
    assert hashes == [digest(script)], 'embedded script hash mismatch'
    assert variants == [variant], 'embedded actual agent variant mismatch'
    data = read_bytes(binary)
    assert digest(data) == manifest['binary']['sha256'], 'binary hash mismatch'
    assert script in data and variant.encode('utf-8') in data, 'binary not bound to fixed embedded bytes'
    # Evaluate only locked metadata/resolver source, never the agent bootstrap.
    # Missing modules keep entries separate: this checks profile19/20, not hooks.
    node = Path('C:/Users/a6044/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe')
    javascript = r"""
const fs=require('node:fs'),vm=require('node:vm');
const c=vm.createContext({});
const profile=fs.readFileSync(process.argv[1],'utf8');
const descriptor=process.argv[2]==='-'?'':fs.readFileSync(process.argv[2],'utf8')+'\n';
vm.runInContext(descriptor+profile+'\nthis.items=resolveTimezoneProfile({module:()=>null});this.frozen=Object.isFrozen(timezoneProfile)&&timezoneProfile.every(Object.isFrozen);',c);
console.log(JSON.stringify({items:c.items,frozen:c.frozen}));
"""
    value = json.loads(subprocess.check_output([str(node), '-e', javascript, str(profile_path),
                                               str(descriptor_path) if probe else '-'], cwd=project))
    expected_apis = ['GetTimeZoneInformation', 'GetDynamicTimeZoneInformation', 'GetTimeZoneInformationForYear',
                     'GetLocalTime', 'SystemTimeToTzSpecificLocalTime', 'SystemTimeToTzSpecificLocalTimeEx',
                     'TzSpecificLocalTimeToSystemTime', 'TzSpecificLocalTimeToSystemTimeEx', 'FileTimeToLocalFileTime',
                     '_localtime32', '_localtime32_s', '_localtime64', '_localtime64_s', '_mktime32', '_mktime64',
                     '_tzset', '_get_timezone', '_get_daylight', '_get_dstbias']
    assert value['frozen'] and [item['api'] for item in value['items']] == expected_apis + (['AnalyzerN5LifecycleProbe'] if probe else [])
    if probe:
        item = value['items'][-1]
        assert item['apiModule'] == 'analyzer-n5-lifecycle-probe.dll' and item['apiCandidates'] == ['AnalyzerN5LifecycleProbe']
    return {'variant': variant, 'profileEntries': len(value['items']),
            'compiledScriptSHA256': digest(script), 'embeddedHeaderSHA256': digest(header_bytes),
            'descriptorSHA256': approved_descriptor['sha256'] if probe else None,
            'binarySHA256': manifest['binary']['sha256'], 'exactEmbeddedScriptInBinary': True}


def isolation_self_check(project, evidence):
    """Actual manifests plus in-memory negatives; never mutate native assets."""
    evidence.mkdir(parents=True, exist_ok=False)
    source = project / 'artifacts/v0.3/n8-20261001'
    manifests = [json.loads((source / name / 'worker-build.json').read_text())
                 for name in ['worker-default-08', 'probe-worker-08']]
    facts = {'kind': 'N8_GATE_ISOLATION_FOCUSED', 'status': 'FAIL', 'targetAttach': 'NOT_RUN',
             'auditSHA256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'cases': []}
    cache = {}
    def data(path):
        path = str(Path(path).resolve())
        if path not in cache: cache[path] = Path(path).read_bytes()
        return cache[path]
    def check(name, original, probe, mutation=None):
        m = json.loads(json.dumps(original)); overrides = {}
        if mutation: mutation(m, overrides)
        try:
            proof = verify_agent_isolation(m, probe, project, lambda p: overrides.get(str(Path(p).resolve()), data(p)))
            assert mutation is None, 'negative admitted: ' + name
            facts['cases'].append({'case': name, 'status': 'PASS', 'proof': proof})
        except (AssertionError, StopIteration) as error:
            if not mutation: raise
            assert not str(error).startswith('negative admitted:'), str(error)
            facts['cases'].append({'case': name, 'status': 'PASS', 'rejected': str(error)})
    def alter_header(m, overrides, transform):
        path = Path(m['binary']['path']).parent / 'trace_agent_embedded.h'
        changed = transform(data(path)); overrides[str(path.resolve())] = changed
        next(item for item in m['inputs'] if Path(item['path']).resolve() == path.resolve())['sha256'] = hashlib.sha256(changed).hexdigest()
    try:
        old_rejects = '/DANALYZER_TRACE_LIFECYCLE_FIXTURE' not in manifests[1]['command']
        assert old_rejects
        facts['cases'].append({'case': 'OLD_actual_probe_predicate', 'status': 'PASS', 'oldAdmission': 'FAIL_EXPECTED'})
        check('NEW_actual_default19', manifests[0], False)
        check('NEW_actual_probe20', manifests[1], True)
        descriptor = project / 'tests/trace_lifecycle_profile.js'
        descriptor_entry = next(item for item in manifests[1]['inputs'] if Path(item['path']).resolve() == descriptor.resolve())
        check('default_probe_input_leak', manifests[0], False, lambda m, o: m['inputs'].append(dict(descriptor_entry)))
        check('missing_probe_descriptor', manifests[1], True, lambda m, o: m.update(inputs=[item for item in m['inputs'] if Path(item['path']).resolve() != descriptor.resolve()]))
        check('wrong_descriptor_hash', manifests[1], True, lambda m, o: next(item for item in m['inputs'] if Path(item['path']).resolve() == descriptor.resolve()).update(sha256='0'*64))
        check('wrong_profile_hash', manifests[0], False, lambda m, o: next(item for item in m['inputs'] if Path(item['path']).name == 'trace_timezone_profile.js').update(sha256='0'*64))
        check('missing_embedded_input', manifests[1], True, lambda m, o: m.update(inputs=[item for item in m['inputs'] if Path(item['path']).name != 'trace_agent_embedded.h']))
        check('probe_wrong_variant_rehashed', manifests[1], True, lambda m, o: alter_header(m, o, lambda b: b.replace(b'fixedAgentVariant = "N5_TEST_ONLY_LIFECYCLE"', b'fixedAgentVariant = "TZ_CORE_1"')))
        check('default_test_variant_rehashed', manifests[0], False, lambda m, o: alter_header(m, o, lambda b: b.replace(b'fixedAgentVariant = "TZ_CORE_1"', b'fixedAgentVariant = "N5_TEST_ONLY_LIFECYCLE"')))
        check('embedded_source_rehashed', manifests[1], True, lambda m, o: alter_header(m, o, lambda b: b.replace(b'api: \'AnalyzerN5LifecycleProbe\'', b'api: \'OtherProbe\'')))
        check('embedded_script_hash_rehashed', manifests[1], True, lambda m, o: alter_header(m, o, lambda b: re.sub(rb'fixedAgentHash = "[0-9a-f]{64}"', b'fixedAgentHash = "' + b'0'*64 + b'"', b)))
        check('wrong_binary_hash', manifests[1], True, lambda m, o: m['binary'].update(sha256='0'*64))
        check('unexpected_native_macro', manifests[0], False, lambda m, o: m['command'].insert(1, '/DANALYZER_TRACE_LIFECYCLE_FIXTURE'))
        check('duplicate_input', manifests[0], False, lambda m, o: m['inputs'].append(dict(m['inputs'][0])))
        facts['status'] = 'PASS'
    finally:
        (evidence / 'result.json').write_text(json.dumps(facts, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'status': facts['status'], 'cases': len(facts['cases']), 'targetAttach': 'NOT_RUN'}))


parser = argparse.ArgumentParser()
parser.add_argument('evidence', type=Path)
parser.add_argument('--regression', default='09')
parser.add_argument('--stage-run', default='stage-audit-05')
parser.add_argument('--run', default='complete-gate-02')
parser.add_argument('--self-check', action='store_true')
parser.add_argument('--controller-manifest', type=Path)
parser.add_argument('--controller-oracle-proof', type=Path)
parser.add_argument('--exit-oracle-proof', type=Path)
parser.add_argument('--stop-handshake-proof', type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent
out = args.evidence.resolve()
if args.self_check:
    isolation_self_check(root, out)
    raise SystemExit(0)
assert Path(args.run).name == args.run and args.run not in ['.', '..']
run_directory = out / args.run; run_directory.mkdir(exist_ok=False)
audit = run_directory / 'audit'; audit.mkdir(exist_ok=False)
layout = root / 'build/v0.3/n8-20261001' / (args.run + '-assets'); layout.mkdir(exist_ok=False)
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
    # A new source-bound stage audit rebinds this tool's changed hash. Older
    # FAIL and scoped PASS records remain immutable at their original paths.
    stage_path = out / args.stage_run / 'result.json'; stage = read(stage_path)
    assert stage['status'] == 'PASS' and stage['regressionGroups'] == 14
    assert stage['reusedNativeRecords'] == 172 and stage['nativeNoTarget'] == 'PASS'
    for item in stage['inputs']: add(item['path'], item['sha256'])
    add(stage_path)
    historical_gate = out / 'pre-attach-gate.json'
    add(historical_gate, '6205da42f1f352db6ecd286ade370e8dfba379952ec229e0d8bdb8862db3ee3a')
    assert read(historical_gate)['status'] == 'FAIL' and read(historical_gate)['completeness'] == 'INCOMPLETE'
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
        isolation = verify_agent_isolation(manifest, destination == 'probe-worker', root)
        gate.setdefault('agentIsolationProofs', {})[destination] = isolation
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
    if args.controller_manifest:
        controller = read(args.controller_manifest)
        assert controller['kind'] == 'N8_FIXED_TEST_ONLY_HOST_BUILD' and controller['exitCode'] == controller['focusedExitCode'] == 0
        assert not controller['nativeModified'] and not controller['productModified']
        default_worker = read(out / 'worker-default-08/worker-build.json')
        assert controller['defaultWorkerSHA256'] == default_worker['binary']['sha256']
        for item in controller['inputs'] + [controller['binary']]: add(item['path'], item['sha256'])
        add(args.controller_manifest)
        assert '/DANALYZER_TESTING' in controller['command']
        assert '/DANALYZER_TRACE_EXPECTED_WORKER_HASH="' + controller['defaultWorkerSHA256'] + '"' in controller['command']
        controller_binary = Path(controller['binary']['path'])
        assert b'N8_TEST_ONLY_FIXED_CONTROLLER' in controller_binary.read_bytes()
        assert all(b'N8_TEST_ONLY_FIXED_CONTROLLER' not in binary.read_bytes() for binary in binaries)
        binaries.append(controller_binary)
        gate['testOnlyController'] = controller['binary']
        assert args.controller_oracle_proof, 'fixed controller requires current unattached oracle proof'
        proof = read(args.controller_oracle_proof)
        expected_cases = {'supported-7x4-x64', 'supported-7x4-x86', 'repeated-supported-x64', 'repeated-supported-x86',
                          'unsupported-1000-exit4-x64', 'unsupported-1000-exit4-x86', 'primary-fixture-error-reader-overlap',
                          'old-reader-close-before-EOF', 'reader-exception-persists-with-EOF-and-join', 'unchanged-maxEvents4-fixed-controller'}
        assert proof['kind'] == 'TEST_ONLY_UNATTACHED_CONTROLLER_ORACLE_PROOF' and proof['status'] == 'PASS'
        assert proof['targetAttach'] == 'NOT_RUN' and not proof['fixtureABIChanged']
        assert len(proof['cases']) == len(expected_cases) and {case['name'] for case in proof['cases']} == expected_cases
        assert all(case['status'] == 'PASS' for case in proof['cases'])
        for item in proof['inputs']: add(item['path'], item['sha256'])
        for path in args.controller_oracle_proof.parent.rglob('*'):
            if path.is_file(): add(path)
        gate['testOnlyControllerOracleProof'] = {'path': str(args.controller_oracle_proof.resolve()), 'sha256': sha(args.controller_oracle_proof)}
        assert args.stop_handshake_proof, 'current stopping controller requires handshake proof'
        handshake = read(args.stop_handshake_proof)
        assert handshake['kind'] == 'N8_TEST_ONLY_STOP_HANDSHAKE_FOCUSED' and handshake['status'] == 'PASS'
        assert handshake['targetAttach'] == 'NOT_RUN' and len(handshake['cases']) == 8
        assert all(case['status'] == 'PASS' for case in handshake['cases'])
        shared = handshake['sharedControllerProof']['preparationHandshake']
        assert shared['oldStopping'] == 'FAIL_EXPECTED' and shared['newStopping'] == 'PASS'
        assert shared['noRecordAfterStop'] and shared['requiredCommandFailure'] and shared['rootReasonPreserved'] and shared['normalRecordProtocolUnchanged']
        assert any(Path(item['path']).resolve() == controller_binary.resolve() and item['sha256'] == controller['binary']['sha256'] for item in handshake['inputs'])
        for item in handshake['inputs']: add(item['path'], item['sha256'])
        for path in args.stop_handshake_proof.parent.rglob('*'):
            if path.is_file(): add(path)
        gate['testOnlyStopHandshakeProof'] = {'path': str(args.stop_handshake_proof.resolve()), 'sha256': sha(args.stop_handshake_proof)}
    # Reuse unchanged dual-architecture fixture binary provenance, never unknown artifacts.
    tree_gate_path = root / 'artifacts/v0.3/n7-exit-evidence-20261001/pre-attach-gate.json'
    tree_gate = read(tree_gate_path); assert tree_gate['status'] == 'PASS'; add(tree_gate_path)
    assert args.exit_oracle_proof, 'fixed exit driver requires current unattached oracle proof'
    exit_proof = read(args.exit_oracle_proof)
    assert exit_proof['kind'] == 'N8_EXIT_ORACLE_UNATTACHED_FOCUSED' and exit_proof['status'] == 'PASS'
    assert exit_proof['targetAttach'] == 'NOT_RUN' and len(exit_proof['cases']) == 3
    assert all(case['status'] == 'PASS' for case in exit_proof['cases'])
    for item in exit_proof['inputs']: add(item['path'], item['sha256'])
    for path in args.exit_oracle_proof.parent.rglob('*'):
        if path.is_file(): add(path)
    gate['testOnlyNaturalExitOracleProof'] = {'path': str(args.exit_oracle_proof.resolve()), 'sha256': sha(args.exit_oracle_proof)}
    tree_locked = {str(Path(item['path']).resolve()): item['sha256'] for item in tree_gate['inputs']}
    add(root / 'tests/trace_tree_fixture.cpp', tree_locked[str((root / 'tests/trace_tree_fixture.cpp').resolve())])
    for arch in ['x64', 'x86']:
        for name in ['trace_tree_fixture.exe', 'trace_tree_child.exe']:
            source = root / ('build/v0.3-n7-multiprocess-20260930/tree-' + arch + '/Release') / name
            copy_locked(source, layout / ('tree-' + arch) / 'Release' / name, tree_locked[str(source)]); binaries.append(source)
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
        add(fixture.command_path)
        for path in fixture.capture.directory.glob('*'):
            if path.is_file(): add(path)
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
    (run_directory / 'pre-attach-gate.json').write_text(json.dumps(gate, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'status': gate['status'], 'completeness': gate['completeness'], 'inputs': len(records), 'realAttach': 'NOT_RUN'}))
