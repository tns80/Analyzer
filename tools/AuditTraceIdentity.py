"""N6 incremental build/provenance and policy gate. Never attaches a target."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('evidence', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    out = args.evidence.resolve()
    records = {}
    result = {'kind': 'N6_IDENTITY_INCREMENTAL_PRE_ATTACH_GATE', 'status': 'FAIL', 'realAttach': 'NOT_RUN',
              'basis': 'V03-S1.2 + N5-AMEND-A/B-20260930', 'inputs': []}

    def add(p, expected=None):
        p = Path(p)
        if not p.is_absolute():
            p = root / p
        p = p.resolve()
        actual = hashlib.sha256(p.read_bytes()).hexdigest()
        if expected and actual != expected:
            raise ValueError('changed locked input: ' + str(p))
        records[str(p)] = {'path': str(p), 'sha256': actual}

    def read(p):
        return json.loads(Path(p).read_text(encoding='utf-8-sig'))

    def execute(command, log):
        with log.open('wb') as f:
            completed = subprocess.run(command, stdout=f, stderr=subprocess.STDOUT, timeout=120)
        if completed.returncode:
            raise ValueError('audit command failed: ' + str(log))
        add(log)

    try:
        native = root / 'artifacts/v0.3/n5-20260930/native/validated-build-manifest.json'
        original = read(native)
        assert original['validation'] == 'PASS'
        superseded = {str((root / p).resolve()) for p in ('tools/BuildFridaWorker.py', 'src/trace_worker.cpp')}
        reused = 0
        for r in original['records']:
            path = Path(r['path'])
            path = path if path.is_absolute() else root / path
            if str(path.resolve()) not in superseded:
                add(path, r['sha256']); reused += 1
        assert reused == 173
        add(native)
        historical = root / 'artifacts/v0.3/n5-amend-ab-final-20260930'
        old_gate = read(historical / 'pre-attach-gate.json')
        assert old_gate['status'] == 'PASS'
        binaries = []
        # Only exact unchanged assets inherit historical gate coverage, never the rebuilt core/host.
        for variant in ('worker', 'caller-smoke'):
            manifest = historical / variant / 'worker-build.json'
            build = read(manifest)
            for r in build['inputs'] + [build['binary']]:
                add(r['path'], r['sha256'])
            add(manifest)
            policy = read(historical / variant / 'no-target-results.json')
            assert policy['sha256'] == build['binary']['sha256'] and all(r['status'] == 'PASS' for r in policy['results'])
            add(historical / variant / 'no-target-results.json')
            binaries.append(Path(build['binary']['path']))
        for arch in ('x64', 'x86'):
            folder = root / f'build/v0.3-n5-20260930/fixtures-{arch}/Release'
            for name in ('trace_fixture.exe', 'trace_caller.dll', 'caller_a.dll', 'caller_b.dll'):
                path = folder / name
                locked = next(r for r in old_gate['inputs'] if Path(r['path']) == path)
                add(path, locked['sha256'])
                binaries.append(path)
        for fault in ('nonce', 'ticks', 'path', 'arch'):
            manifest = out / f'fault-{fault}/worker-build.json'
            build = read(manifest)
            assert build['exitCode'] == 0
            for r in build['inputs'] + [build['binary']]:
                add(r['path'], r['sha256'])
            add(manifest)
            policy_file = out / f'fault-{fault}/no-target-results.json'
            execute([sys.executable, str(root / 'tests/trace_worker_policy.py'), build['binary']['path'],
                     str(policy_file), '--bringup'], out / f'fault-{fault}/no-target.log')
            policy = read(policy_file)
            assert policy['sha256'] == build['binary']['sha256'] and len(policy['results']) == 7
            assert all(r['status'] == 'PASS' for r in policy['results'])
            add(policy_file); binaries.append(Path(build['binary']['path']))
        build = read(out / 'host/host-build.json')
        assert build['exitCode'] == 0
        for r in build['inputs'] + [build['binary']]:
            add(r['path'], r['sha256'])
        add(out / 'host/host-build.json'); binaries.append(Path(build['binary']['path']))
        core = root / 'build/v0.3-n5-20260930/analyzer/Release'
        binaries.extend(core / n for n in ('trace_identity_host.exe', 'analyzer.exe', 'trace_identity_tests.exe'))
        add(core / 'analyzer_core.lib')
        cases = ET.parse(out / 'ctest-results.xml').getroot().findall('.//testcase')
        assert len(cases) == 10 and all(c.find('failure') is None and c.find('error') is None and c.find('skipped') is None for c in cases)
        add(out / 'ctest-results.xml')
        oracle = out / 'identity-real-02/summary.json'
        assert read(oracle)['status'] == 'PASS'
        for r in read(oracle)['inputs']:
            add(r['path'], r['sha256'])
        add(oracle)
        pins = read(root / 'third_party/frida-policy/build-toolchain.json')
        dumpbin = Path(pins['MsvcDirectory']) / 'bin/Hostx64/x64/dumpbin.exe'
        forbidden = re.compile(r'\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b')
        for i, binary in enumerate(binaries):
            add(binary)
            for mode in ('headers', 'imports', 'dependents'):
                log = out / f'binary-{i}.{mode}.txt'
                execute([str(dumpbin), '/' + mode, str(binary)], log)
                if mode == 'imports' and forbidden.search(log.read_text(encoding='utf-8', errors='replace')):
                    raise ValueError('sensitive import: ' + str(binary))
        for folder in ('src', 'tests', 'tools'):
            for p in (root / folder).glob('*'):
                if p.is_file() and p.suffix in ('.h', '.cpp', '.py', '.js', '.cjs'):
                    add(p)
        for p in ('CMakeLists.txt', 'third_party/frida-policy/build-toolchain.json',
                  'V0.3_IMPLEMENTATION_SPEC.md', 'V0.3_ACCEPTANCE_TESTS.md', 'V0.3_EXECUTION_PLAN.md',
                  'V0.3_REPORT_CONTRACT_PROPOSAL.md'):
            add(root / p)
        add(out / 'incremental-source-review.md')
        add(root / 'artifacts/v0.3/n4-freeze-20260929/threshold-freeze.md',
            'ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2')
        add(dumpbin)
        result.update(status='PASS', reusedNativeRecords=reused,
                      checks=['N6 current Observer canonical evidence + same-handle verification',
                              'Ten affected regression groups and fifteen independent identity oracle cases',
                              'Four isolated fixed handshake variants, seven no-target policy cases each',
                              'Exact unchanged native/default agent/worker/fixture hashes',
                              'Current core/host PE imports and scoped source safety review',
                              'Unchanged schema/native initialization/policy/threshold/amendment'])
    finally:
        result['inputs'] = list(records.values())
        (out / 'pre-attach-gate.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'status': result['status'], 'inputs': len(records), 'realAttach': 'NOT_RUN'}))


if __name__ == '__main__':
    main()
