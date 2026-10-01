"""Fixed diagnostic assets gate only. Never attaches; not a TR028 acceptance gate."""
import hashlib,json,re,subprocess,sys,struct
from pathlib import Path
import xml.etree.ElementTree as ET
root=Path(__file__).resolve().parent.parent;out=root/'artifacts/v0.3/n7-diagnostic-20261001'
build=root/'build/v0.3/n7-diagnostic-20261001';records={};gate={'status':'FAIL','purpose':'ONE_INTERNAL_DIAGNOSTIC_ONLY','acceptance':'NOT_RUN','inputs':[],'supersededNonNativeInputs':[]}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def add(p,expected=None):
 p=Path(p);p=p if p.is_absolute() else root/p;p=p.resolve();h=sha(p)
 if expected and h!=expected:raise ValueError('changed input '+str(p))
 records[str(p)]={'path':str(p),'sha256':h}
def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
try:
 original=root/'artifacts/v0.3/n5-20260930/native/validated-build-manifest.json';native=read(original);count=0
 for r in native['records']:
  p=Path(r['path']);p=p if p.is_absolute() else root/p
  if p.resolve() in [(root/'src/trace_worker.cpp').resolve(),(root/'tools/BuildFridaWorker.py').resolve()]:continue
  if p.resolve()==(root/'tests/trace_worker_policy.py').resolve():
   gate['supersededNonNativeInputs'].append({'path':str(p),'oldSha256':r['sha256'],'currentSha256':sha(p),'reason':'Authorized atomic suspended own-worker Job startup; same seven policy cases revalidated on both current variants'})
   add(p);continue
  add(p,r['sha256']);count+=1
 assert count==172 and len(gate['supersededNonNativeInputs'])==1;add(original)
 expected=(root/'src/trace_timezone_profile.js').read_text(encoding='utf-8')+'\n'+(root/'src/trace_agent_bringup.js').read_text(encoding='utf-8')
 binaries=[]
 for variant in ['worker-default','worker-internal']:
  manifest=out/variant/'worker-build.json';m=read(manifest);assert m['exitCode']==0
  assert ('/DANALYZER_N7_INTERNAL_PROGRESS' in m['command'])==(variant=='worker-internal')
  assert (build/variant/'trace_agent_compiled.js').read_text(encoding='utf-8')==expected
  for r in m['inputs']+[m['binary']]:add(r['path'],r['sha256'])
  add(manifest);binary=Path(m['binary']['path']);binaries.append(binary)
  data=binary.read_bytes()
  for marker in [b'INTERNAL_DIAGNOSTIC_NOT_ACCEPTANCE','n7-internal-'.encode('utf-16-le'),b'dispatch_start']:
   assert (marker in data)==(variant=='worker-internal'),marker
  for marker in [b'N7_TEST_ONLY_CHILD_DENIAL',b'AnalyzerN5LifecycleProbe',b'N5_TEST_ONLY_LIFECYCLE']:assert marker not in data
  policy=out/variant/'no-target.json'
  with (out/variant/'no-target.log').open('wb') as f:code=subprocess.run([sys.executable,str(root/'tests/trace_worker_policy.py'),str(binary),str(policy),'--bringup'],stdout=f,stderr=subprocess.STDOUT,timeout=60).returncode
  assert code==0 and len(read(policy)['results'])==7 and all(r['status']=='PASS' and r['startup']['ownJobVerifiedBeforeResume'] and r['startup']['resumePreviousCount']==1 and r['startup']['killOnCloseConfigured'] and r['startup']['inheritedHandleCount']==2 for r in read(policy)['results']);add(policy)
 host=root/'build/v0.3-n5-20260930/analyzer/Release/trace_group_host.exe';binaries.append(host);add(host)
 for name in ['analyzer_core.lib','analyzer_test_core.lib']:add(host.parent/name)
 add(out/'resumed-build.log');add(out/'ctest-results-resumed.xml')
 groups=ET.parse(out/'ctest-results-resumed.xml').getroot().findall('.//testcase');assert len(groups)==12 and all(c.find('failure') is None and c.find('error') is None and c.find('skipped') is None for c in groups)
 for arch,machine in [('x64',0x8664),('x86',0x14c)]:
  old=read(root/'artifacts/v0.3/n7-recovery-20261001/pre-attach-gate.json')
  for name in ['trace_tree_fixture.exe','trace_tree_child.exe']:
   p=root/f'build/v0.3-n7-multiprocess-20260930/tree-{arch}/Release/{name}';r=next(r for r in old['inputs'] if Path(r['path'])==p);add(p,r['sha256']);binaries.append(p)
   data=p.read_bytes();offset=struct.unpack_from('<I',data,60)[0];assert struct.unpack_from('<H',data,offset+4)[0]==machine
 pins=read(root/'third_party/frida-policy/build-toolchain.json');dump=Path(pins['MsvcDirectory'])/'bin/Hostx64/x64/dumpbin.exe';add(dump)
 forbidden=re.compile(r'\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b')
 for i,b in enumerate(binaries):
  for mode in ['headers','imports','dependents']:
   log=out/f'binary-{i}.{mode}.txt'
   with log.open('wb') as f:code=subprocess.run([str(dump),'/'+mode,str(b)],stdout=f,stderr=subprocess.STDOUT).returncode
   assert code==0
   if mode=='imports':assert not forbidden.search(log.read_text(encoding='utf-8',errors='replace'))
   add(log)
 for directory in ['src','tests','tools']:
  for p in (root/directory).glob('*'):
   if p.is_file() and p.suffix in ['.cpp','.h','.js','.cjs','.py']:add(p)
 for name in ['CMakeLists.txt','third_party/frida-policy/build-toolchain.json','REPORT_CONTRACT.md','V0.3_IMPLEMENTATION_SPEC.md','V0.3_ACCEPTANCE_TESTS.md','V0.3_EXECUTION_PLAN.md','V0.3_REPORT_CONTRACT_PROPOSAL.md']:add(root/name)
 add(root/'artifacts/v0.3/n4-freeze-20260929/threshold-freeze.md','ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2')
 unit=read(out/'unit-overlap-resumed/manifest.json');assert unit['exitCode']==unit['testExitCode']==0
 for r in unit['inputs']+[unit['binary']]:add(r['path'],r['sha256'])
 add(out/'unit-overlap-resumed/manifest.json');add(out/'unit-overlap-resumed/result.log');add(out/'diagnostic-source-review.md')
 gate.update(status='PASS',immutableInputsReused=172,affectedNonNativePolicyTestRevalidated=1,regressions=12,diagnosticOnly=True,limits={'slots':4,'maxIdentities':16,'attemptMs':2000,'preparingMs':10000,'cleanupMs':3000,'wireQueuedCount':256,'wireQueuedBytes':524288},ownedTargetCount=6)
finally:
 gate['inputs']=list(records.values());(out/'diagnostic-gate.json').write_text(json.dumps(gate,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'status':gate['status'],'inputs':len(records),'acceptance':'NOT_RUN','purpose':gate['purpose']}))
