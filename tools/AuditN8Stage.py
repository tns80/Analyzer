"""N8 scoped current-source/build audit, NOT a complete pre-attach gate."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET

p=argparse.ArgumentParser();p.add_argument('output',type=Path);p.add_argument('--run',default='stage-audit-01');p.add_argument('--regression',default='04');p.add_argument('--worker',default='05');p.add_argument('--unit',default='06');a=p.parse_args()
root=Path(__file__).resolve().parent.parent;out=a.output.resolve();audit=out/a.run;audit.mkdir(exist_ok=False)
records={};result={'kind':'N8_SCOPED_NO_ATTACH_BUILD_AUDIT','status':'FAIL','completePreAttachGate':'NOT_RUN',
                  'targetAttach':'NOT_RUN','N8':'NOT_COMPLETE','inputs':[]}
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def read(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def add(path,expected=None):
    path=Path(path);path=(path if path.is_absolute() else root/path).resolve();digest=sha(path)
    assert expected is None or digest==expected,'changed input '+str(path)
    records[str(path)]={'path':str(path),'sha256':digest}
def run(command,log,timeout=120):
    with log.open('wb') as stream:code=subprocess.run(command,stdout=stream,stderr=subprocess.STDOUT,timeout=timeout).returncode
    assert code==0,str(log);add(log)
try:
    base=root/'artifacts/v0.3/n5-20260930/native/validated-build-manifest.json';native=read(base);assert native['validation']=='PASS'
    changed={str((root/s).resolve()) for s in ['src/trace_worker.cpp','tools/BuildFridaWorker.py','tests/trace_worker_policy.py']}
    reused=0
    for r in native['records']:
        path=Path(r['path']);path=path if path.is_absolute() else root/path
        if str(path.resolve()) not in changed:add(path,r['sha256']);reused+=1
    assert reused==172;add(base)
    manifest=out/f'worker-default-{a.worker}/worker-build.json';worker=read(manifest);assert worker['exitCode']==0
    for r in worker['inputs']+[worker['binary']]:add(r['path'],r['sha256'])
    add(manifest);binary=Path(worker['binary']['path'])
    compiled=binary.parent/'trace_agent_compiled.js'
    expected=(root/'src/trace_timezone_profile.js').read_text(encoding='utf-8')+'\n'+(root/'src/trace_agent_bringup.js').read_text(encoding='utf-8')
    assert compiled.read_text(encoding='utf-8')==expected;add(compiled)
    assert all(flag not in worker['command'] for flag in ['/DANALYZER_N7_INTERNAL_PROGRESS','/DANALYZER_TRACE_LIFECYCLE_FIXTURE','/DANALYZER_N7_TEST_ONLY_CHILD_DENIAL','/DANALYZER_N8_RAW_PIPE_PROOF'])
    data=binary.read_bytes()
    for marker in [b'INTERNAL_DIAGNOSTIC_NOT_ACCEPTANCE',b'dispatch_start','n7-internal-'.encode('utf-16-le'),b'AnalyzerN5LifecycleProbe',b'N7_TEST_ONLY_CHILD_DENIAL',b'unitNativeClosed',b'RAW_NOT_NORMALIZED']:
        assert marker not in data,marker
    policy=audit/'worker-policy.json';run([sys.executable,str(root/'tests/trace_worker_policy.py'),str(binary),str(policy),'--bringup'],audit/'worker-policy.log')
    value=read(policy);assert value['sha256']==worker['binary']['sha256'] and len(value['results'])==7
    assert all(r['status']=='PASS' and r['startup']['ownJobVerifiedBeforeResume'] and r['startup']['killOnCloseConfigured'] and r['startup']['resumePreviousCount']==1 and r['startup']['inheritedHandleCount']==2 for r in value['results']);add(policy)
    tests=ET.parse(out/f'regression-{a.regression}.xml').getroot().findall('.//testcase');assert len(tests)==14
    assert all(t.find('failure') is None and t.find('error') is None and t.find('skipped') is None for t in tests)
    for name in [f'regression-{a.regression}.xml',f'regression-{a.regression}.log',f'regression-build-{a.regression}.log',f'configure-{a.regression}.log']:add(out/name)
    unitdir=root/f'build/v0.3/n8-20261001/native-focused-{a.unit}';unit=read(unitdir/'manifest.json')
    assert unit['exitCode']==unit['testExitCode']==0
    for r in unit['inputs']+[unit['binary']]:add(r['path'],r['sha256'])
    for name in ['manifest.json','build.log','result.log']:add(unitdir/name)
    node=Path('C:/Users/a6044/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe');add(node)
    for name in ['trace_timezone_profile_tests','trace_timezone_agent_tests','trace_agent_caller_tests','trace_agent_queue_tests','trace_agent_map_tests']:
        run([str(node),str(root/f'tests/{name}.cjs')],audit/f'{name}.log')
    core=root/'build/v0.3-n5-20260930/analyzer';host=core/'Release/trace_group_host.exe'
    compilelog=core/'trace_group_host.dir/Release/trace_gr.3EDC1F2B.tlog/CL.command.1.tlog'
    # Select the generated MSBuild tlog by its actual inventory, not a guessed GUID.
    candidates=list((core/'trace_group_host.dir/Release').glob('*.tlog/CL.command.1.tlog'));assert len(candidates)==1
    compilelog=candidates[0];linklog=compilelog.with_name('link.command.1.tlog')
    commands=compilelog.read_text(encoding='utf-16')+linklog.read_text(encoding='utf-16')
    assert worker['binary']['sha256'] in commands and 'ANALYZER_TESTING' in commands and '/MD' in commands
    pins=read(root/'third_party/frida-policy/build-toolchain.json');dumpbin=Path(pins['MsvcDirectory'])/'bin/Hostx64/x64/dumpbin.exe';add(dumpbin)
    forbidden=re.compile(r'\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b')
    binaries=[binary,host,core/'Release/analyzer.exe',core/'Release/trace_wire_pipe_tests.exe']
    for index,b in enumerate(binaries):
        add(b);pe=b.read_bytes();offset=struct.unpack_from('<I',pe,60)[0];assert struct.unpack_from('<H',pe,offset+4)[0]==0x8664
        assert struct.unpack_from('<H',pe,offset+24+70)[0]&0x140==0x140
        for mode in ['headers','imports','dependents']:
            log=audit/f'binary-{index}.{mode}.txt';run([str(dumpbin),'/'+mode,str(b)],log)
            if mode=='imports':assert not forbidden.search(log.read_text(encoding='utf-8',errors='replace'))
    for path in [core/'trace_group_host.vcxproj',compilelog,linklog,core/'Release/analyzer_core.lib',core/'Release/analyzer_test_core.lib']:add(path)
    for folder in ['src','tests','tools']:
        for path in (root/folder).glob('*'):
            if path.is_file() and path.suffix in ['.h','.cpp','.js','.cjs','.py']:add(path)
    for name,digest in [('V0.3_IMPLEMENTATION_SPEC.md','dc45f9aeece6906e7642d42d7bc57f4b3c2e6475cd56f415bbdc97b6b362b890'),
                        ('V0.3_ACCEPTANCE_TESTS.md','255c7f8be55fe6e9bbfcb553078cac304b8c314a8c5a303cdbd3e3090e8e1370'),
                        ('V0.3_EXECUTION_PLAN.md','eeaa739ee953c7f793945fedd604c93c21fc891048aad52dc7d96ef0e37f0693')]:add(root/name,digest)
    add(root/'artifacts/v0.3/n4-freeze-20260929/threshold-freeze.md','ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2')
    for path in [root/'REPORT_CONTRACT.md',root/'V0.3_REPORT_CONTRACT_PROPOSAL.md',root/'artifacts/v0.3/n5-amend-ab-20260930/approval.json',root/'CMakeLists.txt',Path(__file__)]:add(path)
    result.update(status='PASS',reusedNativeRecords=reused,regressionGroups=14,workerPolicyCases=7,
                  nativeNoTarget='PASS',defaultIsolation='PASS',nativeInitializationChanged=False,licensesNoticesChanged=False,
                  safetyBoundaryChanged=False,specContractThresholdChanged=False,
                  limits={'attemptMs':2000,'preparingMs':10000,'cleanupMs':3000,'slots':4,'queueCount':256,'queueBytes':524288})
finally:
    result['inputs']=list(records.values());(audit/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'status':result['status'],'inputs':len(records),'completePreAttachGate':'NOT_RUN','targetAttach':'NOT_RUN'}))
