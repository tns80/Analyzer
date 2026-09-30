"""Second-stage offline correlation. No worker, target, attach or native calls."""
from pathlib import Path
from datetime import datetime
import collections
import hashlib
import json
root=Path(__file__).resolve().parent.parent
old=root/'artifacts/v0.3/n7-recovery-20261001'
cell=old/'budget-x64';out=root/'artifacts/v0.3/n7-offline-phase2-20261001'
out.mkdir(parents=True,exist_ok=True)
wire=cell/'session/wire.jsonl';rows=[json.loads(s) for s in wire.read_text(encoding='utf-8').splitlines()]
worker=[r for r in rows if r['direction']=='worker-host'];host=[r for r in rows if r['direction']=='host-worker']
stamp=lambda r:datetime.fromisoformat(r['at'].replace('Z','+00:00'))
ack={r['frame']['body']['sequence']:r for r in host if r['frame']['opcode']=='ack'}
targets=[]
for attempt in [r for r in worker if r['frame']['opcode']=='attachAttemptStarted']:
    identity=attempt['frame']['body']['processId'];a=ack[attempt['frame']['batchSequence']]
    facts=[r for r in worker if r['frame']['body'].get('processId')==identity]
    errors=[r for r in facts if r['frame']['opcode']=='error']
    first=next((r for r in errors if r['frame']['body']['code']!='CLEANUP_UNCONFIRMED'),None)
    ready=next((r for r in facts if r['frame']['opcode']=='ready'),None)
    exact='native attach returned failure' if first and first['frame']['body']['stage']=='attach' else 'create-script OR load-script; original shared SCRIPT_ERROR/prepare branch cannot distinguish' if first else 'ready emitted after attach/create/load and identity/resolve'
    targets.append({'processId':identity,'attemptAt':attempt['at'],'attemptACKsentAt':a['at'],
      'firstFailure':None if first is None else first['frame']['body'],'firstFailureAt':None if first is None else first['at'],
      'ACKtoFailureMs':None if first is None else round((stamp(first)-stamp(a)).total_seconds()*1000),
      'knownNativeStage':exact,'readyAt':None if ready is None else ready['at'],
      'readyACKsentAt':None if ready is None else ack[ready['frame']['batchSequence']]['at'],
      'cleanupErrors':[{'at':r['at'],'body':r['frame']['body']} for r in errors if r['frame']['body']['code']=='CLEANUP_UNCONFIRMED'],
      'unobservable':['native operation start/end timestamps','which cancellation caller fired','worker processed ready ACK','record post dispatch','agent record handler/install progress','per-target successful cleanup completion','manager-close/deinit start/done']})
record=next(r for r in host if r['frame']['body'].get('phase')=='record')
stop=next(r for r in host if r['frame']['opcode']=='stop')
last=worker[-1];snapshot=json.loads((cell/'session/result.json').read_text(encoding='utf-8'))
inputs=[wire,cell/'session/result.json',cell/'result.json',cell/'host.stdout.jsonl',cell/'host.stderr.log',old/'pre-attach-gate.json',old/'worker-03/worker-build.json',old/'single-host-04/host-build.json']
report={'kind':'OFFLINE_SAVED_REAL_OS_PLUS_PINNED_SOURCE_REVIEW','status':'DIAGNOSIS_PARTIAL','N7':'NOT_COMPLETE','newAttach':'NOT_RUN',
 'targets':targets,'noticeCounts':dict(collections.Counter(r['frame']['opcode'] for r in worker)),
 'ordering':{'recordSentAt':record['at'],'stopSentAt':stop['at'],'recordToStopMs':round((stamp(stop)-stamp(record)).total_seconds()*1000),
  'lastWorkerNoticeAt':last['at'],'lastWorkerNotice':last['frame'],'lastHostLeaseSentAt':rows[-1]['at'],
  'stopToLastNoticeMs':round((stamp(last)-stamp(stop)).total_seconds()*1000),'lastNoticeToFinalLeaseMs':round((stamp(rows[-1])-stamp(last)).total_seconds()*1000)},
 'nativeFacts':{'cancelledAttachTargets':sum(t['firstFailure'] is not None and t['firstFailure']['stage']=='attach' for t in targets),
  'ambiguousCreateOrLoadTargets':sum(t['firstFailure'] is not None and t['firstFailure']['stage']=='prepare' for t in targets),
  'readyACKsSent':sum(t['readyACKsentAt'] is not None for t in targets),'workerSnapshot':snapshot['workerObservation'],
  'lastProvedProgress':'Worker completed target18804 cleanup task, joined it, and emitted actual unload/detach cancellation diagnostic; host accepted and ACKed it. No proved subsequent worker progress.',
  'managerCloseDeinit':'UNKNOWN, not proved entered or completed; neither silence nor STILL_ACTIVE identifies this call.',
  'contention':'Same pinned Frida context serves preparation, post and cleanup; failed cleanup overlaps later preparation in saved wire. Exact context blocking/queue and cancel origin NOT_CAPTURED.'},
 'localDefects':[{'id':'HOST-DURATION-EPOCH','source':'src/trace_group_host.h record()/idle','fact':'5s duration starts on record command before recording/barrier; spec section4 step5 says from barrier','causality':'Proves early stop timing; does not prove why native operations or record delivery stalled'},
  {'id':'HOST-CLEANUP-DEADLINE','source':'TraceGroupHost::step + Worker::receive/read','fact':'receive computes a fresh deadline per notice; a receive started before stop retains10s; no absolute stop+3s deadline','causality':'Explains host waiting longer than global cleanup budget; does not create native unload/detach cancellation'},
  {'id':'FAILED-CLEANUP-REASON','source':'TraceGroupHost::result(false)','fact':'Generic IPC_ERROR fallback used even though real error is worker response timeout','causality':'Diagnostic misclassification only'}],
 'effectiveTR028Candidate':'NOT_ESTABLISHED: timing/diagnostic fixes alone do not prove recovery of5native failures,0coverage,unconfirmed shared cleanup.',
 'inputs':[{'path':str(p.relative_to(root)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in inputs]}
(out/'diagnosis.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'failedTargets':[{k:t[k] for k in ['processId','knownNativeStage','ACKtoFailureMs']} for t in targets if t['firstFailure']], 'ordering':{k:v for k,v in report['ordering'].items() if k!='lastWorkerNotice'},'effectiveTR028Candidate':report['effectiveTR028Candidate']}))
