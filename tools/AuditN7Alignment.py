"""Current N7 formal-oracle pre-attach gate. No attach or acceptance claims."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET

parser = argparse.ArgumentParser(); parser.add_argument('output', type=Path); parser.add_argument('--run', default='audit-02'); parser.add_argument('--gate-name', default='pre-attach-gate.json'); args = parser.parse_args()
root = Path(__file__).resolve().parent.parent; out = args.output.resolve(); records = {}
audit = out / args.run; audit.mkdir(exist_ok=False)
gate = {'status': 'FAIL', 'realAttach': 'NOT_RUN', 'purpose': 'N7_FORMAL_TR023_028_ALIGNMENT',
        'basis': 'V03-S1.2 + N5-AMEND-A/B-20260930', 'historicalTR028FailuresRetained': 2,
        'nativePreparationRootUnresolved': True, 'cleanupACKBackpressureUnresolved': True, 'inputs': []}


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def read(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def add(p, expected=None):
    p = Path(p); p = (p if p.is_absolute() else root / p).resolve(); digest = sha(p)
    assert expected is None or expected == digest, 'changed locked input ' + str(p)
    records[str(p)] = {'path': str(p), 'sha256': digest}
def run(command, log, timeout=120):
    with log.open('wb') as stream: code = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, timeout=timeout).returncode
    assert code == 0, str(log); add(log)


try:
    native_path = root / 'artifacts/v0.3/n5-20260930/native/validated-build-manifest.json'
    native = read(native_path); assert native['validation'] == 'PASS'
    replaced = {str((root / p).resolve()) for p in ['src/trace_worker.cpp', 'tools/BuildFridaWorker.py', 'tests/trace_worker_policy.py']}
    reused = 0
    for r in native['records']:
        p = Path(r['path']); p = p if p.is_absolute() else root / p
        if str(p.resolve()) not in replaced: add(p, r['sha256']); reused += 1
    assert reused == 172; add(native_path)
    gate['reusedImmutableNativeRecords'] = reused
    gate['nativeInitializationChanged'] = False
    gate['licensesNoticesAffected'] = False
    worker_manifests = [root / 'artifacts/v0.3/n7-pipe-proof-20261001/worker-default/worker-build.json', out / 'child-denial/worker-build.json']
    binaries = []
    expected_script = (root / 'src/trace_timezone_profile.js').read_text(encoding='utf-8') + '\n' + (root / 'src/trace_agent_bringup.js').read_text(encoding='utf-8')
    for index, path in enumerate(worker_manifests):
        m = read(path); assert m['exitCode'] == 0
        for r in m['inputs'] + [m['binary']]: add(r['path'], r['sha256'])
        add(path); binary = Path(m['binary']['path']); binaries.append(binary)
        assert (binary.parent / 'trace_agent_compiled.js').read_text(encoding='utf-8') == expected_script
        assert '/DANALYZER_N7_INTERNAL_PROGRESS' not in m['command']
        assert ('/DANALYZER_N7_TEST_ONLY_CHILD_DENIAL' in m['command']) == (index == 1)
        data = binary.read_bytes()
        for marker in [b'INTERNAL_DIAGNOSTIC_NOT_ACCEPTANCE', 'n7-internal-'.encode('utf-16-le'), b'dispatch_start', b'AnalyzerN5LifecycleProbe', b'N5_TEST_ONLY_LIFECYCLE']:
            assert marker not in data, marker
        assert (b'N7_TEST_ONLY_CHILD_DENIAL' in data) == (index == 1)
        policy = audit / f'policy-{index}.json'
        run([sys.executable, str(root / 'tests/trace_worker_policy.py'), str(binary), str(policy), '--bringup'], audit / f'policy-{index}.log')
        assert all(r['status'] == 'PASS' and r['startup']['ownJobVerifiedBeforeResume'] and r['startup']['killOnCloseConfigured'] and r['startup']['resumePreviousCount'] == 1 and r['startup']['inheritedHandleCount'] == 2 for r in read(policy)['results'])
        assert len(read(policy)['results']) == 7; add(policy)
    core = root / 'build/v0.3-n5-20260930/analyzer'; host = core / 'Release/trace_group_host.exe'; binaries.append(host)
    pins = read(root / 'third_party/frida-policy/build-toolchain.json')
    compiler = Path(pins['MsvcDirectory']) / 'bin/Hostx64/x64/cl.exe'
    project = core / 'trace_group_host.vcxproj'; assert '<WindowsTargetPlatformVersion>10.0.26100.0</WindowsTargetPlatformVersion>' in project.read_text(encoding='utf-8-sig')
    compile_log = core / 'trace_group_host.dir/Release/trace_group_host.tlog/CL.command.1.tlog'
    link_log = compile_log.with_name('link.command.1.tlog')
    commands = compile_log.read_text(encoding='utf-16') + link_log.read_text(encoding='utf-16')
    assert 'ANALYZER_TESTING' in commands and '/MD' in commands and '/O2' in commands
    # MSVC uses ASLR/NX defaults even when no explicit switches appear in tlog.
    host_data = host.read_bytes(); optional = struct.unpack_from('<I', host_data, 60)[0] + 24
    assert struct.unpack_from('<H', host_data, optional + 70)[0] & 0x140 == 0x140
    host_inputs = [root / 'CMakeLists.txt', project, compile_log, link_log, compiler, core / 'Release/analyzer_core.lib', core / 'Release/analyzer_test_core.lib', root / 'tests/trace_group_host.cpp', root / 'third_party/nlohmann/json.hpp', root / 'third_party/frida-policy/build-toolchain.json']
    host_inputs += sorted((root / 'src').glob('*.h')) + sorted((root / 'src').glob('*.cpp'))
    manifest = {'kind': 'CMAKE_SHARED_PRODUCT_COORDINATOR_TEST_DRIVER', 'exitCode': 0, 'compileLinkCommands': commands,
                'toolchain': pins, 'inputs': [{'path': str(p), 'sha256': sha(p)} for p in host_inputs],
                'binary': {'path': str(host), 'sha256': sha(host)}}
    (out / 'host-build.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8'); add(out / 'host-build.json')
    for p in host_inputs + [host]: add(p)
    groups = ET.parse(out / 'ctest-results-02.xml').getroot().findall('.//testcase')
    assert len(groups) == 12 and all(c.find('failure') is None and c.find('error') is None and c.find('skipped') is None for c in groups)
    add(out / 'ctest-results-02.xml'); add(out / 'ctest-02.log'); add(out / 'build-03.log')
    run([sys.executable, str(root / 'tests/trace_n7_partition_tests.py')], audit / 'partition-tests.log')
    unit = read(out / 'native-unit/manifest.json'); assert unit['exitCode'] == unit['testExitCode'] == 0
    for r in unit['inputs'] + [unit['binary']]: add(r['path'], r['sha256'])
    add(out / 'native-unit/manifest.json'); add(out / 'native-unit/result.log')
    previous = read(root / 'artifacts/v0.3/n7-recovery-20261001/pre-attach-gate.json')
    for arch, machine in [('x64', 0x8664), ('x86', 0x14c)]:
        for name in ['trace_tree_fixture.exe', 'trace_tree_child.exe']:
            p = root / f'build/v0.3-n7-multiprocess-20260930/tree-{arch}/Release/{name}'
            locked = next(r for r in previous['inputs'] if Path(r['path']) == p); add(p, locked['sha256']); binaries.append(p)
            data = p.read_bytes(); offset = struct.unpack_from('<I', data, 60)[0]; assert struct.unpack_from('<H', data, offset + 4)[0] == machine
        oracle = audit / f'oracle-{arch}'
        run([sys.executable, str(root / 'tests/trace_tree_oracle.py'), str(root / f'build/v0.3-n7-multiprocess-20260930/tree-{arch}/Release/trace_tree_fixture.exe'), str(oracle)], audit / f'oracle-{arch}.log')
        assert read(oracle / 'standalone.json')['status'] == 'PASS'; add(oracle / 'standalone.json')
    dumpbin = Path(pins['MsvcDirectory']) / 'bin/Hostx64/x64/dumpbin.exe'; add(dumpbin)
    forbidden = re.compile(r'\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b')
    for i, p in enumerate(binaries):
        for mode in ['headers', 'imports', 'dependents']:
            log = audit / f'binary-{i}.{mode}.txt'; run([str(dumpbin), '/' + mode, str(p)], log)
            if mode == 'imports': assert not forbidden.search(log.read_text(encoding='utf-8', errors='replace'))
    node = Path('C:/Users/a6044/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe')
    for name in ['trace_timezone_profile_tests', 'trace_timezone_agent_tests', 'trace_agent_caller_tests']:
        run([str(node), str(root / f'tests/{name}.cjs')], audit / f'{name}.log')
    for folder in ['src', 'tests', 'tools']:
        for p in (root / folder).glob('*'):
            if p.is_file() and p.suffix in ['.cpp', '.h', '.js', '.cjs', '.py']: add(p)
    for name, expected in [('V0.3_IMPLEMENTATION_SPEC.md', 'dc45f9aeece6906e7642d42d7bc57f4b3c2e6475cd56f415bbdc97b6b362b890'), ('V0.3_ACCEPTANCE_TESTS.md', '255c7f8be55fe6e9bbfcb553078cac304b8c314a8c5a303cdbd3e3090e8e1370'), ('V0.3_EXECUTION_PLAN.md', 'eeaa739ee953c7f793945fedd604c93c21fc891048aad52dc7d96ef0e37f0693')]: add(root / name, expected)
    for name in ['REPORT_CONTRACT.md', 'V0.3_REPORT_CONTRACT_PROPOSAL.md']: add(root / name)
    add(root / 'artifacts/v0.3/n4-freeze-20260929/threshold-freeze.md', 'ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2')
    add(out / 'source-review.md')
    if (out / 'observer-review.md').exists(): add(out / 'observer-review.md')
    gate.update(status='PASS', affectedRegressionGroups=12, independentPartitionTests='PASS', nativeNoTargetProof='PASS',
                workerPolicyCases=14, defaultWorker=worker_manifests[0].as_posix(), isolatedDenialWorker=worker_manifests[1].as_posix(),
                limits={'slots': 4, 'attemptMs': 2000, 'preparingMs': 10000, 'cleanupMs': 3000, 'maxIdentities': 16, 'wireQueuedCount': 256, 'wireQueuedBytes': 524288})
finally:
    gate['inputs'] = list(records.values()); (out / args.gate_name).write_text(json.dumps(gate, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'status': gate['status'], 'inputs': len(records), 'realAttach': 'NOT_RUN'}))
