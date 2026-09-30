"""Offline correlation only; never starts a worker or target."""
import hashlib
import json
from datetime import datetime
from pathlib import Path

root=Path(__file__).resolve().parent.parent
old=root/'artifacts/v0.3/n7-multiprocess-20260930'
out=root/'artifacts/v0.3/n7-recovery-20261001'
out.mkdir(parents=True,exist_ok=True)
files=[old/'budget-x64'/p for p in ['result.json','session/result.json','session/wire.jsonl','host.stderr.log','failure-diagnosis.json']]+[old/'stop-review.md',old/'recovery-state.json']
rows=[json.loads(s) for s in files[2].read_text(encoding='utf-8').splitlines()]
start=datetime.fromisoformat(rows[0]['at'].replace('Z','+00:00'))
timeline=[{'elapsedMs':round((datetime.fromisoformat(r['at'].replace('Z','+00:00'))-start).total_seconds()*1000),
           'direction':r['direction'],'sequence':r['frame']['batchSequence'],'opcode':r['frame']['opcode'],
           'processId':r['frame']['body'].get('processId'),'phase':r['frame']['body'].get('phase')} for r in rows]
counts={}
for r in rows:
    if r['direction']=='worker-host':counts[r['frame']['opcode']]=counts.get(r['frame']['opcode'],0)+1
review={'kind':'OFFLINE_SOURCE_AND_SAVED_REAL_OS_EVIDENCE','historicalTR028':'FAIL','newAttach':'NOT_RUN',
    'workerExitCode':'UNKNOWN; original driver did not query before closing its Job',
    'workerException':'UNKNOWN; catch-all returned4 without retaining exception; cannot infer that actual code was4',
    'IPCclose':'Host PeekNamedPipe failed. Worker process/output handle close versus other pipe failure was not retained; no exact origin proved.',
    'watchdog':'Possible direct trigger, not historically proved. Source throws TRACE_TIMEOUT after10s from worker bringup entry; wire spans9.884s.',
    'cleanup':'UNCONFIRMED; no sessionStopped or per-target cleanup progress retained. Destructor cleanup exists, but path execution/outcome unknown.',
    'starvation':'PROVED in source: GroupEngine initially emits16 attempts; ACK synchronously attaches/creates/loads. Poll identity/resolve/ready requires all outgoing notices drained. Shared-predicate TEST_SEAM reproduces13x800ms crossing10s with0polls.',
    'noReady':'Compatible with this mandatory queue gating; does not prove target bootstrap failed or no identity callback existed.',
    'preserved':{'backendNoticeCounts':counts,'allOwnedActualExitCodes':json.loads(files[0].read_text(encoding='utf-8'))['allOwnedNaturalExitCodes']},
    'timeline':timeline,'sourceEvidence':['src/trace_worker.cpp','src/trace_worker_group.h','src/trace_worker_bringup.h','src/trace_worker_client.h','src/trace_group_host.h'],
    'inputs':[{'path':str(p.relative_to(root)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in files]}
(out/'offline-diagnosis.json').write_text(json.dumps(review,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'noticeCounts':counts,'historicalExitAndCleanup':'UNKNOWN/UNCONFIRMED','newAttach':'NOT_RUN'}))
