"""Diagnostic replay of exact regression order and one existing no-target helper."""
import argparse,hashlib,json,subprocess,threading,time
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('output',type=Path);p.add_argument('--diagnostic',action='store_true');p.add_argument('--helper',action='store_true');p.add_argument('--diagnostic-build',default='01');p.add_argument('--compile-overlap',action='store_true');a=p.parse_args()
root=Path(__file__).resolve().parent.parent;out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
build=root/'build/v0.3/n8-20261001'/out.name;build.mkdir(exist_ok=False)
source=root/'build/v0.3-n5-20260930/analyzer/CTestTestfile.cmake';data=source.read_bytes()
data=data.replace(str(root/'artifacts/v0.3/n8-20261001/regression07').replace('\\','/').encode(),str(out/'regression').replace('\\','/').encode())
old=root/'build/v0.3-n5-20260930/analyzer/Release/runtime_tests.exe'
binary=root/f'build/v0.3/n8-20261001/runtime-diagnostic-{a.diagnostic_build}/runtime-unit-diagnostic.exe' if a.diagnostic else old
assert hashlib.sha256(old.read_bytes()).hexdigest()=='ddd5173e47f517bac5acc23b6203e19de28c11956e67fe0528b58e7c20a479c2'
if a.diagnostic:data=data.replace(old.as_posix().encode(),binary.as_posix().encode())
(build/'CTestTestfile.cmake').write_bytes(data)
m={'kind':'RUNTIME_DIAGNOSTIC_ORDER_REPLAY','targetAttach':'NOT_RUN','historicalFailureRetained':True,'binary':{'path':str(binary),'sha256':hashlib.sha256(binary.read_bytes()).hexdigest()},'oldCTestFileSHA256':hashlib.sha256(source.read_bytes()).hexdigest(),'helperRuns':[]}
helper_thread=None;compile_thread=None
def compile_original_tests():
 import os
 # Reproduce the original two mechanical compile failures outside the worktree.
 for name,manifest,source_file in [('native','artifacts/v0.3/n8-20261001/native-focused-08/manifest.json','tests/trace_preparation_native_tests.cpp'),('host','artifacts/v0.3/n8-20261001/host-08/host-build.json','tests/trace_bringup_host.cpp')]:
  record=json.loads((root/manifest).read_text());data=subprocess.check_output(['git','show','51db703:'+source_file],cwd=root);source=build/(name+'-original.cpp');source.write_bytes(data)
  command=record['command'].copy();command=[str(source) if Path(x).name==Path(source_file).name else x for x in command]
  command=[('/Fe:'+str(build/(name+'-original.exe'))) if x.startswith('/Fe:') else ('/Fo:'+str(build/(name+'-original.obj'))) if x.startswith('/Fo:') else ('/MAP:'+str(build/(name+'-original.map'))) if x.startswith('/MAP:') else x for x in command]
  environment=os.environ.copy()
  environment.update({k:v for k,v in json.loads((root/'artifacts/v0.3/n8-20261001/worker-default-07/worker-build.json').read_text())['environment'].items() if v is not None})
  with (out/(name+'-original-build.log')).open('wb') as f:code=subprocess.run(command,cwd=build,env=environment,stdout=f,stderr=subprocess.STDOUT,timeout=60).returncode
  m.setdefault('originalCompileReplay',[]).append({'name':name,'command':command,'exitCode':code,'sourceSHA256':hashlib.sha256(data).hexdigest()})
def helpers():
 manifest=root/'artifacts/v0.3/n8-20261001/pump-proof-05/manifest.json';v=json.loads(manifest.read_text());assert v['status']=='PASS'
 host=next(x['binary'] for x in v['builds'] if x['variant']=='host');probe=next(x['binary'] for x in v['builds'] if x['variant']=='new')
 for x in [host,probe]:assert hashlib.sha256(Path(x['path']).read_bytes()).hexdigest()==x['sha256']
 for n in range(14):
  d=out/f'helper-{n+1:02d}';d.mkdir();cmd=[host['path'],probe['path'],str(d),'latency']
  with (d/'driver.log').open('wb') as f:
   process=subprocess.Popen(cmd,stdout=f,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW);start=time.monotonic()
   m['helperRuns'].append({'command':cmd,'pid':process.pid,'startMonotonic':start,'type':'same pinned no-target pump binary, not a candidate re-acceptance','exitCode':process.wait(timeout=15)})
if a.helper:helper_thread=threading.Thread(target=helpers);helper_thread.start()
if a.compile_overlap:compile_thread=threading.Thread(target=compile_original_tests);compile_thread.start()
cmd=[str(root/'tools/toolchain/cmake-4.4.3-windows-x86_64/bin/ctest.exe'),'--test-dir',str(build),'-C','Release','-E','^PERFORMANCE-','--output-on-failure','--output-junit',str(out/'ctest.xml')]
with (out/'ctest.log').open('wb') as f:r=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,timeout=180)
m['command']=cmd;m['ctestExitCode']=r.returncode
if helper_thread:helper_thread.join()
if compile_thread:compile_thread.join()
if a.diagnostic:
 records=[]
 for p in binary.parent.glob('runtime-diag-*.jsonl'):
  rows=[json.loads(s) for s in p.read_text().splitlines()]
  records.append({'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'rows':rows})
 (out/'diagnostic-raw-collection.json').write_text(json.dumps(records,indent=2)+'\n')
(out/'result.json').write_text(json.dumps(m,indent=2)+'\n');print(json.dumps({'ctestExitCode':r.returncode,'helperRuns':len(m['helperRuns']),'targetAttach':'NOT_RUN'}))
