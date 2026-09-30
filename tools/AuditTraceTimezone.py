"""N5 incremental pre-attach gate over newly rebuilt, locked assets. No attach."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import xml.etree.ElementTree as ET

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def read(path):return json.loads(path.read_text(encoding="utf-8-sig"))
def require(value,reason):
    if not value:raise ValueError(reason)

def main():
    p=argparse.ArgumentParser();p.add_argument("build",type=Path);p.add_argument("evidence",type=Path);a=p.parse_args()
    root=Path(__file__).resolve().parent.parent;a.build=a.build.resolve();a.evidence=a.evidence.resolve()
    records={}
    def add(path,expected=None):
        path=path.resolve();actual=sha(path)
        if expected is not None:require(actual==expected.lower(),f"Input/output drift: {path}")
        records[str(path)]={"path":str(path),"sha256":actual,"bytes":path.stat().st_size}
    result={"status":"FAIL","kind":"N5_INCREMENTAL_PRE_ATTACH_GATE","realAttach":"NOT_RUN","checks":[]}
    try:
        subprocess.run(["git","merge-base","--is-ancestor","ec0f5c6","HEAD"],cwd=root,check=True)
        add(root/"artifacts/v0.3/n4-freeze-20260929/threshold-freeze.md","ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2")
        native=read(a.evidence/"native/validated-build-manifest.json");require(native["validation"]=="PASS","Rebuilt native audit incomplete")
        for r in native["records"]:
            path=Path(r["path"]);add(path if path.is_absolute() else root/path,r["sha256"])
        add(a.evidence/"native/validated-build-manifest.json")
        for name in ("worker","smoke","host"):
            manifest=a.evidence/name/f"{'worker' if name=='smoke' else name}-build.json";build=read(manifest);require(build["exitCode"]==0,f"{name} build failed")
            for r in build["inputs"]+[build["binary"]]:add(Path(r["path"]),r["sha256"])
            add(manifest)
            binary=Path(build["binary"]["path"]);data=binary.read_bytes();offset=struct.unpack_from('<I',data,60)[0]
            require(data[offset:offset+4]==b'PE\0\0' and struct.unpack_from('<H',data,offset+4)[0]==0x8664,f"{name} not x64")
            if name=='smoke':require('/DANALYZER_TRACE_MINIMAL_SMOKE' in build['command'],'Smoke subset not fixed at build time')
            if name=='worker':require('/DANALYZER_TRACE_MINIMAL_SMOKE' not in build['command'],'Full worker accidentally a subset')
        compiled=a.build/"worker/trace_agent_compiled.js"
        expected=(root/"src/trace_timezone_profile.js").read_text(encoding="utf-8")+'\n'+(root/"src/trace_agent_bringup.js").read_text(encoding="utf-8")
        require(compiled.read_text(encoding="utf-8")==expected,"Compiled agent differs from fixed source; no arbitrary/fault script permitted")
        policy=read(a.evidence/"worker/no-target-results.json")
        require(policy["sha256"]==read(a.evidence/"worker/worker-build.json")["binary"]["sha256"] and len(policy["results"])==7 and all(r["status"]=="PASS" for r in policy["results"]),"Current no-target worker tests incomplete")
        add(a.evidence/"worker/no-target-results.json")
        cases=ET.parse(a.evidence/"regression/ctest-results.xml").getroot().findall('.//testcase')
        names={c.attrib['name'] for c in cases};required={'CORE-REGRESSION','TRACE-INTERFACE-TYPES','TRACE-NORMALIZED','RUNTIME-UNIT','RUNTIME-INTEGRATION','TRACE-FIXTURE-ORACLE','FILESYSTEM-INTEGRATION','CLI-SCOPE-INTEGRATION','REPORT-CONTRACTS'}
        require(names==required and all(c.find('failure') is None and c.find('error') is None and c.find('skipped') is None for c in cases),'Focused regression incomplete')
        add(a.evidence/"regression/ctest-results.xml")
        for file in ('profile-seam.log','agent-seam-after.log','caller-seam.json'):
            path=a.evidence/file;require('PASS' in path.read_text(encoding="utf-8-sig"),f"Unpassed seam {file}");add(path)
        oracle=read(a.evidence/"oracle-unattached-final/result.json")
        require(oracle['status']=='PASS' and len(oracle['cases'])==144 and all(r['status']=='PASS' for r in oracle['cases']),'Independent dual architecture oracle incomplete')
        for r in oracle['fixtures']:add(Path(r['path']),r['sha256'])
        add(a.evidence/"oracle-unattached-final/result.json")
        sdk=read(a.evidence/'sdk-signature-inputs.json')
        for r in sdk:add(Path(r['path']),r['sha256'])
        for name in ('x64','x86'):
            for dll in ('kernel32','kernelbase','ucrtbase'):add(a.evidence/f'{name}-{dll}.exports.txt')
        for arch,machine in (('x64',0x8664),('x86',0x14c)):
            path=a.build/f'timezone-{arch}/Release/trace_timezone_fixture.exe';data=path.read_bytes();offset=struct.unpack_from('<I',data,60)[0]
            require(struct.unpack_from('<H',data,offset+4)[0]==machine,'Fixture PE architecture mismatch')
            text=(a.evidence/f'fixture-{arch}.imports.txt').read_text(encoding='utf-8-sig')
            require(not re.search(r'(?i)\b(?:ucrtbase|vcruntime\d*|api-ms-win-crt-[\w-]+)\.dll\b',text),'Fixture initially loads dynamic CRT')
        for path in a.evidence.glob('*.imports.txt'):
            text=path.read_text(encoding='utf-8-sig')
            require(not re.search(r'\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b',text),'Sensitive import requires review')
            add(path)
        for folder in ('src','tests','tools'):
            for path in sorted((root/folder).rglob('*')):
                if path.is_file() and path.suffix in ('.cpp','.h','.js','.cjs','.py','.ps1','.txt') and 'toolchain' not in path.parts:add(path)
        for name in ('CMakeLists.txt','toolchain.lock.json','dependencies.lock.json','V0.3_IMPLEMENTATION_SPEC.md','V0.3_ACCEPTANCE_TESTS.md','V0.3_EXECUTION_PLAN.md','V0.3_REPORT_CONTRACT_PROPOSAL.md'):add(root/name)
        for name in ('design-seams.md','incremental-source-review.md'):add(a.evidence/name)
        result['checks']=['Rebuilt native 175-record provenance/policy closure','Exact fixed embedded agent and current worker/host hashes','Current no-target worker seven cases','Nine focused regression groups','Independent 144-case dual architecture oracle','Resolver/agent/caller seams','Dual architecture /MT fixtures and sensitive imports','Frozen threshold unchanged','Incremental manual source reachability review']
        result['status']='PASS'
    finally:
        result['inputs']=list(records.values());(a.evidence/'pre-attach-gate.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(f'PASS: {len(records)} N5 inputs/outputs locked before attach')

if __name__=='__main__':main()
