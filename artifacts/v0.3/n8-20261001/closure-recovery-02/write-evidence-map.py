"""Review-only evidence update. Preserve whole-TR/package states and gaps.
No automatic closure, old evidence rewriting, tests or target attach.
"""
import copy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

root=Path(__file__).resolve().parents[4]
base=root/'artifacts/v0.3/n8-20261001'
out=base/'current-closure-map-02'
assert not out.exists()
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def read(path):return json.loads((base/path).read_text(encoding='utf-8-sig'))
def entry(path,levels,observation):
    return {'path':str(base/path),'sha256':sha(base/path),'levels':levels,'observed':observation,
            'wholeTRDecision':'NOT_INFERRED_FROM_COMPONENT_PASS'}

mapping=copy.deepcopy(read('current-closure-map-01/closure-map.json'))
checks={}
for name,file in [('focused','closure-focused-07/manifest.json'),('closureAudit','closure-audit-03/result.json'),
                  ('scopedAudit','stage-audit-12/result.json'),('completeGate','complete-gate-09/pre-attach-gate.json')]:
    value=read(file);assert value['status']=='PASS'
    for item in value['inputs']:assert sha(item['path'])==item['sha256'],item['path']
    checks[name]={'path':str(base/file),'sha256':sha(base/file),'status':value['status'],'inputs':len(value['inputs'])}
assert read('complete-gate-09/pre-attach-gate.json')['completeness']=='COMPLETE'
assert read('closure-recovery-02/affected-regression.json')['status']=='PASS'
for key in ['defaultWorker','probeWorker','bringupHost','controller']:
    asset=mapping['assets'][key]
    assert sha(asset['manifest'])==asset['manifestSHA256']
    assert sha(asset['binary']['path'])==asset['binary']['sha256']
for name in ['V0.3_IMPLEMENTATION_SPEC.md','V0.3_ACCEPTANCE_TESTS.md','V0.3_EXECUTION_PLAN.md']:
    assert sha(root/name)==mapping['requirements'][name]['sha256']

model=entry('closure-focused-07/manifest.json',['TEST_SEAM'],
            'Final source frozen before build and checked after: five cases/2665 assertions; actual callback and no-target private pipe/Job10s watchdog PASS.')
unit=entry('closure-recovery-02/affected-regression.json',['TEST_SEAM'],
           'Same final model binary:30 existing normalized/model unit cases/2092 assertions PASS. Fixed producer path excluded here to preserve previous files.')
producer=entry('closure-focused-07/producer/result.json',['TEST_SEAM actual contained worker/pipe/Job'],
               'Unsupported architecture MODEL INPUT, actual worker describes and stops, individual ACK, exit0; existing SessionModel is closed/failed, zero ready/binding/window/event. Internal producer changes only analysis.status in real generated prior static/Observer JSON. Public N9 CLI NOT_RUN.')
invalid=entry('closure-focused-07/producer/invalid-preflight-producer.json',['REAL_OS without attach','TEST_SEAM failure producer'],
              'Actual invalid PID Observer/native error retained; no identity or SessionModel fabricated, no attach, no facts and overall failed. Public N9 CLI NOT_RUN.')
unavailable=entry('closure-focused-07/producer/unavailable-producer.json',['TEST_SEAM actual fixed asset admission'],
                  'Actual BACKEND_UNAVAILABLE exception before model/worker; same failure status policy makes prior report partial without altering existing facts. No fake normalized message.')
partial=entry('closure-focused-07/producer/partial-producer.json',['TEST_SEAM existing SessionModel'],
              'Existing model partial/unconfirmed terminal, one accepted event/first receivedAt preserved, same producer changes only prior analysis.status. Model inputs are seam, not REAL_OS attach.')
callback=entry('closure-focused-07/callback-test.log',['TEST_SEAM pinned native/raw callback'],
               'Exact2s GCancellable plus actual Frida message callback/raw queue/poll SCRIPT_ERROR sanitization, owned cleanup and late-ACK non-revival. Historical target native stall root NOT_PROVED.')
budget=entry('closure-focused-07/budget/result.json',['TEST_SEAM actual private pipe/pump/Job/pinned native'],
             'Actual10s preparing watchdog:24 leases, ordered individual ACKs, immutable TRACE_TIMEOUT, shared native close0ms and held worker exit0. No target or normalized fake ready/coverage/event.')
raw=entry('closure-focused-07/model-test.log',['TEST_SEAM existing model'],
          'Cumulative compact raw16776988 bytes/1279 retained; next13118 refused before16MiB with known lower bound and unknown loss, normalized11275388. Five final cases include unknown/ARM bridge and honest failure partition.')
safety=entry('closure-audit-03/result.json',['source audit','policy audit','hash/provenance audit'],
             'Ten dedicated current privacy/dataflow/fixed-interface checks; final producer unchanged-old-facts assertions; exact-current invalid PID host preflight; current source685+ records verified.')
gate=entry('complete-gate-09/pre-attach-gate.json',['source audit','binary audit','policy audit','independent unattached oracle'],
           'Fresh complete run from start:672 input hashes, actual default19/probe20 descriptor/embed/native provenance/isolation, Job, fixture/unmap/held-exit checks PASS. Admission alone is not whole-TR acceptance.')
queue=entry('stage-audit-12/trace_agent_queue_tests.log',['TEST_SEAM actual fixed agent VM'],
            'Current queue/cap/in-flight/loss tests PASS; no product/default/probe source drift.')
maps=entry('stage-audit-12/trace_agent_map_tests.log',['TEST_SEAM actual fixed agent VM'],
           'Actual4096 active/history map bound and4097 rejection PASS; immutable budget/stop epoch and caller unknown.')

# Explicit supplement inventory only: all original statuses/missing scenes stay.
supplements={
    'TR-005':[safety,gate],
    'TR-029':[invalid,entry('closure-audit-03/invalid-pid/result.json',['REAL_OS without attach'],
                           'Current exact host09 command and SHA, actual Windows NOT_OBSERVED/nativeError87, no worker/identity/event, failed Observer.')],
    'TR-030':[model,producer,partial,invalid,unit],
    'TR-031':[],
    'TR-032':[unavailable,model],
    'TR-033':[model,raw,producer],
    'TR-034':[unit,gate],
    'TR-035':[callback,model,unit,safety],
    'TR-036':[callback,budget,partial,model,unit],
    'TR-037':[raw,unit,queue,maps],
    'TR-047':[safety,gate]
}
before={row['id']:(row['status'],copy.deepcopy(row['missingMinimumScenes'])) for row in mapping['TRs']}
for row in mapping['TRs']:
    row['newCurrentEvidence']=supplements[row['id']]
    row['wholeTRReassessment']='PENDING_EXPLICIT_REVIEW' if row['status']=='PARTIAL' else 'SEALED_CURRENT_EVIDENCE_RETAINED'
assert before=={row['id']:(row['status'],row['missingMinimumScenes']) for row in mapping['TRs']}
mapping.update(at=datetime.now(timezone.utc).isoformat(),phase='EVIDENCE_UPDATE_WITHOUT_WHOLE_TR_PROMOTION',
               currentClosureProofs=checks,N8='NOT_COMPLETE',N9='NOT_STARTED',newTargetAttach=False,
               wholeTRStateChanged=False,originalMissingScenesRetained=True,
               approvalReview={'status':'REJECTED_NOT_APPLIED',
                               'action':'write-reviewed-map.py blanket TR status/COMPLETE assignments',
                               'reason':'automatic review rejected uniformly setting all TRs PASS, N8 COMPLETE and clearing gaps as potential fabricated acceptance',
                               'effect':'Review-only map preserves prior whole-TR states and gaps; no mandatory semantic/test/audit/gate FAIL inferred'},
               initialMap={'path':str(base/'current-closure-map-01/closure-map.json'),
                           'sha256':sha(base/'current-closure-map-01/closure-map.json')},
               currentOutstandingAction='Explicit whole-TR clause decision on the concrete new producer/focused evidence; no new attach needed solely for admission or history repetition',
               historicalPreparationRoot='UNKNOWN; no repair inferred',
               historicalRegression07='FAIL retained; UNRESOLVED_HISTORICAL_TRANSIENT/rootCause UNKNOWN',
               legacySystemUcrtLifecycle='BLOCKED/historical FAIL retained; approved B is own DLL only',
               packageBoundary={'N8':'internal existing-model failure producer and transport/budget proofs',
                                'N9':'Public trace CLI/revision4 serializer/validator/exit codes NOT_RUN',
                                'N10':'consolidated final/performance/leak gates NOT_RUN'})
out.mkdir()
(out/'closure-map.json').write_text(json.dumps(mapping,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
lines=['# Current N8 closure evidence update —2026-10-02','',
       'Basis: unchanged V03-S1.2 + N5-AMEND-A/B-20260930; recovery base145fee8. N7 sealed; N8 NOT_COMPLETE; N9 NOT_STARTED. No new target attach.', '',
       'This review-only update preserves the initial whole-TR states and original missing-scene list. New focused evidence is listed separately and does not automatically promote a whole TR. The rejected completion/map patch was not applied.', '',
       'Final5 closure cases/2665 assertions; affected30 unit cases/2092 assertions; actual callback/2s and private-pipe10s proof PASS. New closure audit03 and scoped audit12/373 PASS; fresh COMPLETE gate09/672 PASS. Product/default/probe/host/controller/fixtures unchanged.', '',
       '| TR | Whole state retained | New component evidence |','|---|---|---|']
for row in mapping['TRs']:lines.append(f"| {row['id']} | {row['status']} | {len(row['newCurrentEvidence'])} |")
for row in mapping['TRs']:
    lines.extend(['',f"## {row['id']}",'',row['formalRequirement']['rawRow'],''])
    if row['missingMinimumScenes']:
        lines.append('Original missing-scene entries retained for explicit review: '+', '.join(x['id'] for x in row['missingMinimumScenes'])+'.')
    for e in row['newCurrentEvidence']:
        path=Path(e['path']).relative_to(base).as_posix()
        lines.append(f"- [{path}](../{path}) — {', '.join(e['levels'])}: {e['observed']} SHA256 `{e['sha256']}`.")
    if not row['newCurrentEvidence']:lines.append('Sealed exact-current evidence unchanged; no REAL_OS replay.')
lines.extend(['','## Producer and evidence boundaries','',
              'Actual failed worker/pipe terminal uses the existing closed SessionModel plus generated static/Observer facts and one internal status policy. The partial-model case is explicitly TEST_SEAM; unavailable is an actual asset-admission exception before model/worker creation; invalid PID keeps the real Error/Observer diagnostics. Only analysis.status changes; no new trace field or schema, identity, ready, binding, window, event or detach success is invented.', '',
              'N9 public trace CLI/revision4 serialization/validator/findings/exit codes and N10 consolidated final gates are NOT_RUN. The shared failure policy proof is not a claim that the public future CLI has executed.', '',
              'Prior REAL_OS controller02 remains labeled02; unchanged default08/host09/fixture and reviewed unaffected control branches justify reuse. Current controller03 execution is not retroactively assigned to old cells. TR03110/10 and TR037 small-max dual arch are sealed, not rerun. N7 is not reopened.', '',
              'No native init,2s/10s/absolute3s, queue/cap, worker count, ACK/order, Job/policy/privilege/ACL, schema/spec/amendment or threshold changes.', '',
              'All history retained: regression07 partialx2/root UNKNOWN, compile failures, TR028 FAILx2/native preparation stalls, original ACK-backpressure defect, TR031 controller FAIL, TR037 bad-count FAIL and legacy system-UCRT BLOCKED/historical FAIL.', '',
              'Approval-service stream failures are COMMAND_NOT_EXECUTED/APPROVAL_INFRA_FAILURE, not project FAIL. Separately, automatic review rejected the un-applied completion map because it uniformly assigned PASS/COMPLETE and cleared gaps. This safer evidence-only map retains whole states; the concrete seven PARTIAL decisions remain for explicit review.', '',
              'Next exact action: review TR029/030/033/035/036/037/047 clause decisions against this evidence and formal rows; do not rerun sealed matrices or start N9. This checkpoint is PARTIAL, not N8 completion.'])
(out/'closure-map.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
print(json.dumps({'wholeStatesUnchanged':True,'N8':'NOT_COMPLETE','N9':'NOT_STARTED','newTargetAttach':False,'checks':checks}))
