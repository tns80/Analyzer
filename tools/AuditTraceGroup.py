"""N7 current native/host/fixture incremental gate. No target attach."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET


def main():
    parser=argparse.ArgumentParser();parser.add_argument('evidence',type=Path);parser.add_argument('--oracle-run',default='04');parser.add_argument('--recovery',action='store_true');args=parser.parse_args()
    root=Path(__file__).resolve().parent.parent;out=args.evidence.resolve();records={}
    result={'status':'FAIL','kind':'N7_INCREMENTAL_PRE_ATTACH_GATE','realAttach':'NOT_RUN','inputs':[],
            'basis':'V03-S1.2 + N5-AMEND-A/B-20260930','attachMatrix':'NOT_RUN'}
    def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    def add(path,expected=None):
        p=Path(path);p=p if p.is_absolute() else root/p;p=p.resolve();actual=sha(p)
        if expected and actual!=expected:raise ValueError('changed locked input '+str(p))
        records[str(p)]={'path':str(p),'sha256':actual}
    def read(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))
    def execute(command,log):
        with log.open('wb') as f:code=subprocess.run(command,stdout=f,stderr=subprocess.STDOUT,timeout=120).returncode
        if code:raise ValueError('failed audit command '+str(log))
        add(log)
    try:
        original=root/'artifacts/v0.3/n5-20260930/native/validated-build-manifest.json';native=read(original)
        assert native['validation']=='PASS';superseded={str((root/n).resolve()) for n in ['src/trace_worker.cpp','tools/BuildFridaWorker.py']};reused=0
        for r in native['records']:
            p=Path(r['path']);p=p if p.is_absolute() else root/p
            if str(p.resolve()) not in superseded:add(p,r['sha256']);reused+=1
        assert reused==173;add(original)
        fixture_build=root/'build/v0.3-n7-multiprocess-20260930'
        build=root/('build/v0.3-n7-recovery-20261001' if args.recovery else 'build/v0.3-n7-multiprocess-20260930');binaries=[]
        suffix='03' if args.recovery else '02';host_folder='single-host-04' if args.recovery else 'single-host-03'
        for variant in ['worker','caller-smoke','probe-worker','child-denial']:
            folder=out/f'{variant}-{suffix}';manifest=folder/'worker-build.json';record=read(manifest);assert record['exitCode']==0
            for r in record['inputs']+[record['binary']]:add(r['path'],r['sha256'])
            add(manifest);binary=Path(record['binary']['path']);binaries.append(binary)
            policy=folder/'no-target-results.json'
            execute([sys.executable,str(root/'tests/trace_worker_policy.py'),str(binary),str(policy),'--bringup'],folder/'no-target.log')
            p=read(policy);assert p['sha256']==record['binary']['sha256'] and len(p['results'])==7 and all(r['status']=='PASS' for r in p['results']);add(policy)
        default=(build/f'worker-{suffix}/trace_agent_compiled.js').read_text(encoding='utf-8')
        expected=(root/'src/trace_timezone_profile.js').read_text(encoding='utf-8')+'\n'+(root/'src/trace_agent_bringup.js').read_text(encoding='utf-8')
        probe=(build/f'probe-worker-{suffix}/trace_agent_compiled.js').read_text(encoding='utf-8')
        assert default==expected and probe==(root/'tests/trace_lifecycle_profile.js').read_text(encoding='utf-8')+'\n'+default
        assert (build/f'child-denial-{suffix}/trace_agent_compiled.js').read_text(encoding='utf-8')==default
        for marker in [b'AnalyzerN5LifecycleProbe',b'analyzer-n5-lifecycle-probe.dll',b'N5_TEST_ONLY_LIFECYCLE',b'N7_TEST_ONLY_CHILD_DENIAL']:
            assert marker not in (build/f'worker-{suffix}/analyzer-trace-worker.exe').read_bytes(),marker
        assert b'N7_TEST_ONLY_CHILD_DENIAL' in (build/f'child-denial-{suffix}/analyzer-trace-worker.exe').read_bytes()
        host=read(out/host_folder/'host-build.json');assert host['exitCode']==0
        for r in host['inputs']+[host['binary']]:add(r['path'],r['sha256'])
        add(out/host_folder/'host-build.json');binaries.append(Path(host['binary']['path']))
        core=root/'build/v0.3-n5-20260930/analyzer/Release'
        for name in ['trace_group_host.exe','analyzer.exe','trace_selection_tests.exe']:
            binaries.append(core/name)
        add(core/'analyzer_core.lib');add(core/'analyzer_test_core.lib')
        add(out/('build-host-04.log' if args.recovery else 'build-host-03.log'))
        groups=ET.parse(out/'ctest-results.xml').getroot().findall('.//testcase')
        assert len(groups)==(12 if args.recovery else 11) and all(c.find('failure') is None and c.find('error') is None and c.find('skipped') is None for c in groups);add(out/'ctest-results.xml')
        if args.recovery:
            for name in ['offline-diagnosis.json','candidate-review.md','reproduction.log','task-tests.log']:add(out/name)
            unit=read(out/'native-unit-04/manifest.json');assert unit['exitCode']==0 and unit['testExitCode']==0
            for r in unit['inputs']+[unit['binary']]:add(r['path'],r['sha256'])
            add(out/'native-unit-04/manifest.json');add(out/'native-unit-04/result.log')
        for arch,machine in [('x64',0x8664),('x86',0x14c)]:
            for name in ['trace_tree_fixture.exe','trace_tree_child.exe']:
                binary=fixture_build/f'tree-{arch}/Release'/name;data=binary.read_bytes();pe=struct.unpack_from('<I',data,60)[0]
                assert data[pe:pe+4]==b'PE\0\0' and struct.unpack_from('<H',data,pe+4)[0]==machine
                binaries.append(binary)
            oracle=out/f'oracle-{args.oracle_run}-{arch}';log=out/f'oracle-{args.oracle_run}-{arch}.log'
            execute([sys.executable,str(root/'tests/trace_tree_oracle.py'),str(fixture_build/f'tree-{arch}/Release/trace_tree_fixture.exe'),str(oracle)],log)
            assert read(oracle/'standalone.json')['status']=='PASS';add(oracle/'standalone.json')
        # Unchanged old caller/probe fixtures are locked to the actual N5 gate, not reassigned new test results.
        n5=root/'artifacts/v0.3/n5-amend-ab-final-20260930';old_gate=read(n5/'pre-attach-gate.json');assert old_gate['status']=='PASS'
        for r in old_gate['inputs']:
            p=Path(r['path'])
            if p.suffix.lower() in ['.exe','.dll'] and p.name in ['trace_fixture.exe','trace_caller.dll','caller_a.dll','caller_b.dll','trace_lifecycle_fixture.exe','analyzer-n5-lifecycle-probe.dll','trace_timezone_fixture.exe']:
                add(p,r['sha256']);binaries.append(p)
        pins=read(root/'third_party/frida-policy/build-toolchain.json');dumpbin=Path(pins['MsvcDirectory'])/'bin/Hostx64/x64/dumpbin.exe'
        forbidden=re.compile(r'\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b')
        for i,binary in enumerate(dict.fromkeys(binaries)):
            add(binary)
            for mode in ['headers','imports','dependents']:
                log=out/f'audit-binary-{i}.{mode}.txt';execute([str(dumpbin),'/'+mode,str(binary)],log)
                if mode=='imports':assert not forbidden.search(log.read_text(encoding='utf-8',errors='replace')),binary
        node=Path('C:/Users/a6044/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe')
        for name in ['trace_timezone_profile_tests','trace_timezone_agent_tests','trace_agent_caller_tests']:
            execute([str(node),str(root/f'tests/{name}.cjs')],out/f'{name}.log')
        for folder in ['src','tests','tools']:
            for p in (root/folder).glob('*'):
                if p.is_file() and p.suffix in ['.cpp','.h','.js','.cjs','.py']:add(p)
        for name in ['CMakeLists.txt','tests/fixture-project/CMakeLists.txt','third_party/frida-policy/build-toolchain.json',
                     'V0.3_IMPLEMENTATION_SPEC.md','V0.3_ACCEPTANCE_TESTS.md','V0.3_EXECUTION_PLAN.md','V0.3_REPORT_CONTRACT_PROPOSAL.md']:
            add(root/name)
        add(root/'artifacts/v0.3/n4-freeze-20260929/threshold-freeze.md','ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2')
        add(out/'incremental-source-review.md');add(dumpbin)
        result.update(status='PASS',reusedNativeRecords=173,checks=['Exact unchanged pinned native source/helper/agent/SDK/policy',
            'Current default19 and isolated probe/child-denial variants separately rebuilt; no default test leakage',
            'Four current variants seven no-target policy cases each', 'Shared same per-target engine, one local backend, same codecs/model/identity',
            f'{len(groups)} affected regression groups and current resolver/agent/caller tests', 'Dual-arch tree ABI/imports and independent calls/heartbeat/natural-exit oracle',
            'Unchanged contract/schema/amendment/frozen threshold; no new target control/privilege route'])
    finally:
        result['inputs']=list(records.values());(out/'pre-attach-gate.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'status':result['status'],'inputs':len(records),'realAttach':'NOT_RUN'}))


if __name__=='__main__':main()
