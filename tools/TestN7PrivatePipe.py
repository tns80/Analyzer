"""Fixed no-target raw private-pipe proof; never executes target attach.

Uses the exact product worker pump via compile-time instantiation and the SAME
Worker host. Raw data workload is not normalized evidence or a lifecycle backend.
"""
from pathlib import Path
import hashlib,json,os,subprocess,sys
root=Path(__file__).resolve().parent.parent
outBase=root/'artifacts/v0.3/n7-pipe-proof-20261001';out=outBase
run=1
while (out/'manifest.json').exists():
 run+=1;out=outBase/('run-%02d'%run)
build=root/'build/v0.3/n7-pipe-proof-20261001'
out.mkdir(parents=True,exist_ok=True);build.mkdir(parents=True,exist_ok=True)
old=root/'artifacts/v0.3/n7-diagnostic-20261001/worker-default/worker-build.json'
record=json.loads(old.read_text(encoding='utf-8'))
env=dict(os.environ);env.update({k:v for k,v in record['environment'].items() if v is not None})
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def execute(command,log,timeout=60):
 with log.open('wb') as f:result=subprocess.run(command,cwd=build,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
 return result.returncode
manifest={'status':'FAIL','kind':'TEST_SEAM_NO_TARGET_ACTUAL_PRIVATE_PIPE','targetAttach':'NOT_RUN','acceptance':'NOT_RUN','baseWorkerManifest':{'path':str(old),'sha256':sha(old)},'builds':[],'tests':[]}
try:
 inputs=[Path(r['path']) for r in record['inputs']]+[root/'tests/trace_pipe_pump_probe.cpp',root/'tests/trace_pipe_pump_host.cpp',root/'src/trace_worker_client.h',root/'src/trace_host_deadlines.h',Path(__file__)]
 # All source/SDK/library/policy/initialization inputs from the fixed route remain
 # exact. Only authorized product pump template extraction is a changed source.
 for r in record['inputs']:
  if Path(r['path']).resolve()!=root/'src/trace_worker.cpp':assert sha(r['path'])==r['sha256'],r['path']
 for variant,define in [('old',None),('decoupled','PIPE_PROBE_DECOUPLED'),('preparation','PIPE_PROBE_PREPARATION'),('preparation-no-backpressure','PIPE_PROBE_NO_BACKPRESSURE'),('bounds','PIPE_PROBE_BOUNDS'),('byte-cap','PIPE_PROBE_BYTE_CAP')]:
  d=build/variant;d.mkdir(exist_ok=True);binary=d/'pipe-probe.exe'
  cmd=record['command'].copy();cmd=[str(root/'tests/trace_pipe_pump_probe.cpp') if Path(x).name=='trace_worker.cpp' else x for x in cmd]
  cmd=[('/Fe:'+str(binary)) if x.startswith('/Fe:') else ('/Fo:'+str(d/'probe.obj')) if x.startswith('/Fo:') else ('/MAP:'+str(d/'probe.map')) if x.startswith('/MAP:') else x for x in cmd]
  cmd.insert(1,'/I'+str(root/'src'));cmd.insert(1,'/DANALYZER_N7_INTERNAL_PROGRESS')
  if define:cmd.insert(1,'/D'+define)
  if variant=='preparation-no-backpressure':cmd.insert(1,'/DPIPE_PROBE_PREPARATION')
  code=execute(cmd,out/(variant+'-build.log'));manifest['builds'].append({'variant':variant,'command':cmd,'exitCode':code})
  assert code==0,variant+' compile failed'
  manifest['builds'][-1]['binary']={'path':str(binary),'sha256':sha(binary)}
 host=build/'pipe-host.exe';compiler=record['command'][0]
 lib=root/'build/v0.3-n5-20260930/analyzer/Release/analyzer_test_core.lib';inputs.append(lib)
 cmd=[compiler,'/nologo','/std:c++20','/O2','/MD','/EHsc','/utf-8','/W4','/DNOMINMAX','/DWIN32_LEAN_AND_MEAN','/DUNICODE','/D_UNICODE','/I'+str(root/'src'),'/I'+str(root/'third_party'),str(root/'tests/trace_pipe_pump_host.cpp'),'/Fe:'+str(host),'/Fo:'+str(build/'host.obj'),'/link',str(lib),'bcrypt.lib','version.lib','psapi.lib','/DYNAMICBASE','/NXCOMPAT']
 code=execute(cmd,out/'host-build.log');manifest['builds'].append({'variant':'host','command':cmd,'exitCode':code});assert code==0,'host compile'
 manifest['builds'][-1]['binary']={'path':str(host),'sha256':sha(host)}
 for name,variant,mode in [('cleanup-old-slow','old','slow'),('cleanup-old-fast-control','old','fast'),('cleanup-decoupled-slow','decoupled','slow'),('preparation-context-and-backpressure','preparation','preparation'),('preparation-without-backpressure','preparation-no-backpressure','preparation'),('queue-cap','bounds','bounds'),('byte-cap','byte-cap','bounds'),('bad-ack','old','bad-ack'),('duplicate-ack','old','duplicate-ack')]:
  d=out/name;d.mkdir(exist_ok=True)
  code=execute([str(host),str(build/variant/'pipe-probe.exe'),str(d),mode],d/'driver.log',20)
  t={'name':name,'driverExit':code};manifest['tests'].append(t);assert code==0,name+' driver'
  r=json.loads((d/'result.json').read_text(encoding='utf-8'));p=r['probe'];t.update(probe=p,jobVerified=r['ownJobVerified'],framesOrdered=r['allRawFramesOrdered'])
  assert p['targetAttach']=='NOT_RUN' and t['jobVerified'] and t['framesOrdered']
  assert not p['sinkTruncated'] and p['sinkFailures']==0
  assert any(x['stage']=='deinit' and x.get('action')=='done' for x in p['timeline'])
  if r['received']>1:assert r['oneFrameACKChecks']>0
  if name=='cleanup-old-slow':assert p['operationsStarted']<6 and not p['allACKBefore3s'] and r['sameAbsoluteHostCleanupDeadlineApplied'] and r['transportOutcome'].startswith('CLEANUP_UNCONFIRMED:')
  if name=='cleanup-old-fast-control':t['completeCleanupCriterion']='PASS' if p['operationsPublished']==6 and p['nativeWorkBefore3s'] and p['allACKBefore3s'] else 'FAIL';t['note']='No added ACK delay; actual pump/host timing is measured, not presumed fast'
  if name=='cleanup-decoupled-slow':assert p['operationsPublished']==6 and p['nativeWorkBefore3s'] and not p['allACKBefore3s'];t['candidateCompleteCleanup']='FAIL'
  if name=='preparation-context-and-backpressure':
   returns=[x for x in p['timeline'] if x['stage']=='native_cancelled_return'];publishes=[x for x in p['timeline'] if x['stage']=='native_result_published'];polls=[x for x in p['timeline'] if x['stage']=='post_drain_control_poll']
   assert len(returns)==len(publishes)==4 and min(x['ms'] for x in returns)>=2000 and len(polls)==1 and max(x['ms'] for x in publishes)<polls[0]['ms']
   t['nativeCancellationCausedByACK']='NOT_PROVED; forced own context block is independent of ACK';t['actualReadyRegistration']='NOT_RUN; no fake normalized notices'
  if name=='preparation-without-backpressure':assert p['emitted']==p['acked']==0 and p['operationsPublished']==4 and sum(x['stage']=='native_cancelled_return' for x in p['timeline'])==4
  if name=='queue-cap':assert any(x['stage']=='TRACE_BUDGET_EXCEEDED' for x in p['timeline']) and p['emitted']==256 and p['maxPending']<=256
  if name=='byte-cap':assert p['emitted']==p['acked']==0 and any(x['stage']=='TRACE_BUDGET_EXCEEDED' for x in p['timeline'])
  if name in ['bad-ack','duplicate-ack']:assert p['error']=='PROTOCOL_ERROR'
 manifest.update(status='PASS',completeTR028RepairCandidate=False,cleanupWireCandidate='NOT_VIABLE_AT_CONTROLLED_ACK_LATENCY',newTargetAttach='NOT_RUN')
finally:
 manifest['inputs']=[{'path':str(p),'sha256':sha(p)} for p in dict.fromkeys(inputs)]
 (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'status':manifest.get('status','FAIL'),'tests':len(manifest['tests']),'completeTR028RepairCandidate':False,'targetAttach':'NOT_RUN'}))
