"""Incremental gate for approved N5 A/B. No attach; runs owned offline oracles."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def require(value,why):
    if not value:raise ValueError(why)

def main():
    p=argparse.ArgumentParser();p.add_argument('build',type=Path);p.add_argument('evidence',type=Path)
    p.add_argument('--host-generation',choices=['02','03'],default='02');a=p.parse_args()
    root=Path(__file__).resolve().parent.parent;build=a.build.resolve();out=a.evidence.resolve()
    reports=out/('audit-caller-03' if (out/'caller-smoke/worker-build.json').exists() else f'audit-host-{a.host_generation}');reports.mkdir(exist_ok=True)
    pins=json.loads((root/'third_party/frida-policy/build-toolchain.json').read_text(encoding='utf-8-sig'))
    dumpbin=Path(pins['MsvcDirectory'])/'bin/Hostx64/x64/dumpbin.exe'
    records={};result={'kind':'N5_AMEND_INCREMENTAL_PRE_ATTACH_GATE','status':'FAIL','basis':'V03-S1.2 + N5-AMEND-A/B-20260930','realAttach':'NOT_RUN','checks':[]}
    def add(path,expected=None):
        path=Path(path).resolve();value=sha(path)
        require(expected is None or value==expected.lower(),'hash drift '+str(path));records[str(path)]={'path':str(path),'sha256':value,'bytes':path.stat().st_size}
    def execute(command,log):
        r=subprocess.run(command,cwd=root,capture_output=True);log.write_bytes(r.stdout+r.stderr);add(log);require(r.returncode==0,'failed '+str(command));return r
    try:
        add(root/'artifacts/v0.3/n4-freeze-20260929/threshold-freeze.md','ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2')
        approval=json.loads((out/'approval.json').read_text());require(approval['amendmentId']=='N5-AMEND-A/B-20260930','approval scope')
        add(root/'artifacts/v0.3/n5-local-requirement-review-20260930/proposal.md',approval['proposalSHA256'])
        add(root/'artifacts/v0.3/n5-local-requirement-review-20260930/proposed.diff',approval['proposedDiffSHA256']);add(out/'approval.json')
        old=root/'artifacts/v0.3/n5-20260930/native/validated-build-manifest.json';native=json.loads(old.read_text());require(native['validation']=='PASS','historical native provenance')
        superseded={str((root/n).resolve()) for n in ['tools/BuildFridaWorker.py','src/trace_worker.cpp']}
        reuse=[]
        for r in native['records']:
            path=Path(r['path']);path=path if path.is_absolute() else root/path
            if str(path.resolve()) in superseded:continue
            add(path,r['sha256']);reuse.append(str(path))
        require(len(reuse)==173,'unexpected native reused set');add(old);result['reusedNativeRecords']=len(reuse)
        result['supersededHistoricalWorkerInputs']=sorted(superseded)
        variants=['worker','probe-worker']+(['caller-smoke'] if (out/'caller-smoke/worker-build.json').exists() else [])
        for variant in variants:
            manifest=out/variant/'worker-build.json';r=json.loads(manifest.read_text());require(r['exitCode']==0,'worker build')
            for item in r['inputs']+[r['binary']]:add(item['path'],item['sha256'])
            add(manifest)
            existing=out/variant/'no-target-results.json'
            if not existing.exists():execute([sys.executable,str(root/'tests/trace_worker_policy.py'),r['binary']['path'],str(existing),'--bringup'],out/variant/'no-target.log')
            policy=json.loads((out/variant/'no-target-results.json').read_text());require(len(policy['results'])==7 and all(x['status']=='PASS' for x in policy['results']),'seven no-target cases');add(out/variant/'no-target-results.json')
            require(policy['sha256']==r['binary']['sha256'],'policy result must belong to exact current binary')
        host=out/f'host-{a.host_generation}/host-build.json';r=json.loads(host.read_text());require(r['exitCode']==0,'host build')
        for item in r['inputs']+[r['binary']]:add(item['path'],item['sha256'])
        add(host)
        default=(build/'worker/trace_agent_compiled.js').read_text();isolated=(build/'probe-worker/trace_agent_compiled.js').read_text()
        expected=(root/'src/trace_timezone_profile.js').read_text()+'\n'+(root/'src/trace_agent_bringup.js').read_text()
        descriptor=(root/'tests/trace_lifecycle_profile.js').read_text()
        require(default==expected and isolated==descriptor+'\n'+default,'shared implementation diverged')
        for literal in [b'AnalyzerN5LifecycleProbe',b'analyzer-n5-lifecycle-probe.dll',b'N5_TEST_ONLY_LIFECYCLE']:
            require(literal not in (build/'worker/analyzer-trace-worker.exe').read_bytes() and literal.decode() not in default,'test descriptor leaked into default')
            require(literal in (build/'probe-worker/analyzer-trace-worker.exe').read_bytes(),'fixed isolated descriptor missing')
        node=Path('C:/Users/a6044/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe');add(node)
        for name in ['trace_timezone_profile_tests','trace_timezone_agent_tests','trace_agent_caller_tests']:
            execute([str(node),str(root/f'tests/{name}.cjs')],reports/f'{name}.log');add(root/f'tests/{name}.cjs')
        cases=ET.parse(out/'ctest-results.xml').getroot().findall('.//testcase')
        require(len(cases)==9 and all(c.find('failure') is None and c.find('error') is None and c.find('skipped') is None for c in cases),'nine current regressions');add(out/'ctest-results.xml')
        binaries=[build/'worker/analyzer-trace-worker.exe',build/'probe-worker/analyzer-trace-worker.exe',Path(r['binary']['path'])]
        if 'caller-smoke' in variants:binaries.append(build/'caller-smoke/analyzer-trace-worker.exe')
        if (out/'caller-fixture-reuse.json').exists():
            reuse=json.loads((out/'caller-fixture-reuse.json').read_text())
            for item in reuse['records']:
                add(item['path'],item['sha256'])
                if Path(item['path']).suffix in ['.exe','.dll']:binaries.append(Path(item['path']))
            add(out/'caller-fixture-reuse.json')
        for arch,machine in [('x64',0x8664),('x86',0x14c)]:
            for name in ['trace_timezone_fixture.exe','trace_lifecycle_fixture.exe','analyzer-n5-lifecycle-probe.dll']:
                binary=build/f'timezone-{arch}/Release/{name}';data=binary.read_bytes();offset=struct.unpack_from('<I',data,60)[0]
                require(data[offset:offset+4]==b'PE\0\0' and struct.unpack_from('<H',data,offset+4)[0]==machine,'fixture architecture')
                binaries.append(binary)
                if name.endswith('.dll'):
                    optional=offset+24;entry=struct.unpack_from('<I',data,optional+16)[0];require(entry==0,'probe DLL has initialization entry')
                    exports=execute([str(dumpbin),'/exports',str(binary)],reports/f'probe-{arch}.exports.txt').stdout.decode(errors='replace')
                    require('AnalyzerN5LifecycleProbe' in exports,'actual fixed export')
        forbidden=re.compile(r'\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b')
        for i,binary in enumerate(binaries):
            add(binary)
            for mode in ['imports','headers','dependents']:
                text=execute([str(dumpbin),'/'+mode,str(binary)],reports/f'binary-{i}.{mode}.txt').stdout.decode(errors='replace')
                require(not(mode=='imports' and forbidden.search(text)),'sensitive import requires audit')
                if binary.name in ['trace_lifecycle_fixture.exe','analyzer-n5-lifecycle-probe.dll'] and mode=='imports':
                    require(not re.search(r'(?i)\b(?:ucrtbase|api-ms-win-crt-[\w-]+)\.dll\b',text),'probe oracle eager UCRT dependency')
        sys.path.insert(0,str(root/'tests'));from trace_timezone_oracle import Fixture
        standalone=[]
        for arch in ['x64','x86']:
            f=Fixture(build/f'timezone-{arch}/Release/trace_lifecycle_fixture.exe',reports/f'probe-unattached-{arch}.jsonl')
            try:
                ready=f.next();require(not ready['initialProbeState']['namedPresent'],'independent initial absence')
                for generation in [1,2]:
                    f.command('load');require(f.next()['kind']=='loaded','load oracle')
                    f.command('call 1 1 a');call=f.next();require(call['return']==0x4e354142 and call['lastError']==0x5a123456 and f.next()['actualCalls']==1,'fixed standalone oracle')
                    f.command('unload');u=f.next();require(u['freeLibrarySucceeded'] and not any(u['moduleState'][k] for k in ['namedPresent','addressPresent','listed','oldImageMapped']),'standalone true unmap')
                f.command('h');require(f.next()['kind']=='heartbeat','heartbeat');f.command('q');require(f.next()['exitCode']==0 and f.process.wait(timeout=5)==0,'natural exit')
                standalone.append({'architecture':arch,'status':'PASS'})
            finally:f.finish()
            add(reports/f'probe-unattached-{arch}.jsonl')
        result['standaloneProbeOracle']=standalone
        gum=root/'build/v0.3-n5-20260930/frida-core/subprojects/frida-gum'
        for n in ['gum/guminterceptor.c','gum/gummoduleregistry.c','gum/backend-windows/gummoduleregistry-windows.c','gum/backend-windows/gummodule-windows.c','bindings/gumjs/gumquickinterceptor.c','bindings/gumjs/gumquickprocess.c']:add(gum/n)
        add(out/'incremental-source-review.md')
        for folder in ['src','tests','tools']:
            for f in (root/folder).glob('*'):
                if f.is_file() and f.suffix in ['.js','.cjs','.cpp','.h','.py']:add(f)
        for n in ['tests/timezone-fixture-project/CMakeLists.txt','tests/trace_lifecycle_probe_x64.def','tests/trace_lifecycle_probe_x86.def','third_party/frida-policy/build-toolchain.json','V0.3_IMPLEMENTATION_SPEC.md','V0.3_ACCEPTANCE_TESTS.md','V0.3_EXECUTION_PLAN.md','V0.3_REPORT_CONTRACT_PROPOSAL.md']:add(root/n)
        add(dumpbin);add(Path(pins['Python']));add(root/'tools/toolchain/cmake-4.4.3-windows-x86_64/bin/cmake.exe')
        result.update(status='PASS',checks=['173 unchanged native provenance records; 2 rebuilt worker inputs','Default19/isolated20 exact script sharing and default binary isolation','Both worker variants seven no-target cases','Focused resolver/agent/caller and nine regression groups','Actual dual architecture PE/exports/imports and no-entry owned probe','Standalone actual load/unmap/reload oracle','Pinned discard-before-onRemoved/trampoline/refcount review','Unchanged schema/policy/native init/frozen threshold'])
    finally:
        result['inputs']=list(records.values());(out/'pre-attach-gate.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'status':result['status'],'inputs':len(records),'realAttach':'NOT_RUN'}))

if __name__=='__main__':main()
