"""Fixed no-attach unit binary against the current pinned worker build inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
p=argparse.ArgumentParser();p.add_argument('worker_manifest',type=Path);p.add_argument('output',type=Path);p.add_argument('--internal-progress',action='store_true');a=p.parse_args()
root=Path(__file__).resolve().parent.parent;record=json.loads(a.worker_manifest.read_text(encoding='utf-8'))
out=a.output.resolve();out.mkdir(parents=True,exist_ok=True);binary=out/'preparation-native-tests.exe'
cmd=record['command'].copy();source=root/'tests/trace_preparation_native_tests.cpp'
cmd=[str(source) if str(x).endswith('src\\trace_worker.cpp') or str(x).endswith('src/trace_worker.cpp') else x for x in cmd]
cmd=[('/Fe:'+str(binary)) if x.startswith('/Fe:') else ('/Fo:'+str(out/'preparation-tests.obj')) if x.startswith('/Fo:') else ('/MAP:'+str(out/'preparation-tests.map')) if x.startswith('/MAP:') else x for x in cmd]
cmd.insert(1,'/I'+str(root/'src'))
if a.internal_progress:cmd.insert(1,'/DANALYZER_N7_INTERNAL_PROGRESS')
env=dict(os.environ);env.update({k:v for k,v in record['environment'].items() if v is not None})
with (out/'build.log').open('wb') as log:code=subprocess.run(cmd,cwd=out,env=env,stdout=log,stderr=subprocess.STDOUT).returncode
inputs=[Path(r['path']) for r in record['inputs'] if Path(r['path']).name!='trace_worker.cpp']+[source,root/'src/trace_internal_progress.h',Path(__file__),a.worker_manifest.resolve()]
proof={'kind':'TEST_SEAM_NO_TARGET_ATTACH','command':cmd,'exitCode':code,'inputs':[{'path':str(s),'sha256':hashlib.sha256(s.read_bytes()).hexdigest()} for s in inputs]}
if code==0:
    proof['binary']={'path':str(binary),'sha256':hashlib.sha256(binary.read_bytes()).hexdigest()}
    with (out/'result.log').open('wb') as log:proof['testExitCode']=subprocess.run([str(binary)],stdout=log,stderr=subprocess.STDOUT,timeout=10).returncode
    code=proof['testExitCode']
(out/'manifest.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf-8');print(json.dumps({'buildExit':proof['exitCode'],'testExit':proof.get('testExitCode')}));raise SystemExit(code)
