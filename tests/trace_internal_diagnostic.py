"""Exactly one six-target INTERNAL session. Never TR028/REAL_OS acceptance PASS."""
import hashlib,json,queue,subprocess,threading,time
from pathlib import Path
from trace_tree_oracle import Tree
root=Path(__file__).resolve().parent.parent;out=root/'artifacts/v0.3/n7-diagnostic-20261001'
gate=json.loads((out/'diagnostic-gate.json').read_text(encoding='utf-8'))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
assert gate['status']=='PASS' and gate['purpose']=='ONE_INTERNAL_DIAGNOSTIC_ONLY' and gate['acceptance']=='NOT_RUN'
for r in gate['inputs']:assert sha(Path(r['path']))==r['sha256'],r['path']
host=root/'build/v0.3-n5-20260930/analyzer/Release/trace_group_host.exe'
worker=root/'build/v0.3/n7-diagnostic-20261001/worker-internal/analyzer-trace-worker.exe'
fixture=root/'build/v0.3-n7-multiprocess-20260930/tree-x64/Release/trace_tree_fixture.exe'
for p in [host,worker,fixture,Path(__file__).resolve()]:assert any(Path(r['path'])==p for r in gate['inputs'])
# Exclusive ledger prevents accidental diagnostic retry, including after failures.
with (out/'diagnostic-attempt.json').open('x',encoding='utf-8') as f:
 json.dump({'kind':'INTERNAL_DIAGNOSTIC_NOT_ACCEPTANCE','acceptance':'NOT_RUN','authorizedSessions':1,'targetCount':6,'gateHash':sha(out/'diagnostic-gate.json')},f,indent=2)
cell=out/'internal-six-x64';cell.mkdir(exist_ok=False);session=cell/'session'
result={'kind':'INTERNAL_DIAGNOSTIC_NOT_ACCEPTANCE','status':'NOT_RUN','acceptance':'NOT_RUN','TR028':'NOT_RUN','captureOutcome':'pending',
        'workerHash':sha(worker),'hostHash':sha(host),'fixtureHash':sha(fixture),'gateHash':sha(out/'diagnostic-gate.json')}
tree=None;driver=None;messages=queue.Queue();seen=[]
try:
 tree=Tree(fixture,cell/'oracle',depth=0,fanout=5);assert len(tree.descendants())==6
 before={p:tree.command(p,'g 1') for p in tree.nodes};heartbeats={p:tree.command(p,'h') for p in tree.nodes}
 with (cell/'host.stdout.jsonl').open('w',encoding='utf-8') as log,(cell/'host.stderr.log').open('wb') as err:
  driver=subprocess.Popen([str(host),str(tree.root['pid']),'existing-tree',str(worker),str(session),'diagnostic'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,text=True,encoding='utf-8',creationflags=subprocess.CREATE_NO_WINDOW)
  def pump():
   for line in driver.stdout:
    log.write(line);log.flush();messages.put(json.loads(line))
  thread=threading.Thread(target=pump,daemon=True);thread.start()
  def wait(kind):
   deadline=time.monotonic()+20
   while time.monotonic()<deadline:
    try:row=messages.get(timeout=.05)
    except queue.Empty:
     if driver.poll() is not None:return None
     continue
    seen.append(row)
    if row.get('kind')==kind:return row
   raise RuntimeError('diagnostic driver milestone watchdog '+kind)
  def control(text):driver.stdin.write(text+'\n');driver.stdin.flush()
  frozen=wait('frozen');assert frozen is not None and frozen['candidateCount']==6
  observer=json.loads((session/'observer.json').read_text(encoding='utf-8'))
  facts=[p for p in observer['runtimeObservation']['processes'] if p['cycle']==frozen['observerCycle']]
  assert {p['pid'] for p in facts}==tree.descendants()
  for p in facts:assert p['creationTimeTicks']==tree.nodes[p['pid']]['creationTimeTicks'] and p['path']==tree.nodes[p['pid']]['path']
  result['independentExpectedC']=[p['id'] for p in facts];result['frozen']=frozen
  control('prepare');prepared=wait('prepared');result['preparedMilestone']=prepared
  if prepared:
   control('record');recording=wait('recording');result['recordingMilestone']=recording
   if recording:
    result['during']={p:tree.command(p,'g 1') for p in tree.nodes}
    result['heartbeatAfter']={p:tree.command(p,'h') for p in tree.nodes}
    wait('detached')
  result['hostExitCode']=driver.wait(timeout=5)
  thread.join(timeout=1)
 result['captureOutcome']='completed' if result['hostExitCode']==0 else 'driver_failed'
 result['before']=before
except Exception as error:
 result['captureOutcome']='driver_or_harness_failed';result['error']=str(error)
finally:
 if driver is not None and driver.poll() is None:
  # Only exact owned test host; its Job contains only the worker, never targets.
  driver.kill();driver.wait(timeout=5);result['ownedHostWatchdog']='triggered'
 if tree is not None:
  tree.finish();result['allOwnedOSNaturalExitCodes']=[0]*len(tree.nodes)
 if (session/'wire.jsonl').exists():
  frames=[json.loads(s) for s in (session/'wire.jsonl').read_text(encoding='utf-8').splitlines()]
  if frames:
   nonce=frames[0]['frame']['nonce'];progress=worker.parent/('n7-internal-'+nonce+'.jsonl')
   if progress.exists():
    (cell/'native-progress.jsonl').write_bytes(progress.read_bytes());result['progressHash']=sha(progress)
    result['lastProgress']=json.loads(progress.read_text(encoding='utf-8').splitlines()[-1])
    result['nativeProgressPath']=str(progress)
 result['milestones']=seen
 (cell/'diagnostic-result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'captureOutcome':result['captureOutcome'],'acceptance':'NOT_RUN','hostExitCode':result.get('hostExitCode'),'lastProgress':result.get('lastProgress')}))
