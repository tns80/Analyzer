"""Apply seven explicitly accepted user decisions, with per-clause evidence.
Keep original missing-scene entries/history. No product/test/tool changes or
uniform status/gap rewrite. Package completion awaits separate consistency.
"""
import copy
import hashlib
import json
import os
from pathlib import Path

root=Path(__file__).resolve().parents[4]
base=root/'artifacts/v0.3/n8-20261001'
out=Path(__file__).resolve().parent
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def read(path):return json.loads(Path(path).read_text(encoding='utf-8'))
old_path=base/'current-closure-map-02/closure-map.json'
old=read(old_path);mapping=copy.deepcopy(old);rows={r['id']:r for r in mapping['TRs']}
decision=out/'user-decision.md'
assert decision.is_file() and not (out/'closure-map.json').exists()

def evidence(path,levels,proves):
    path=(base/path).resolve()
    return {'path':str(path),'sha256':sha(path),'levels':levels,'proves':proves}
def component(clause,refs):return {'formalClausePart':clause,'evidence':refs}
def accept_details(tr,components,resolutions):
    row=rows[tr]
    assert row['status']=='PARTIAL'
    previous={s['id'] for s in row['missingMinimumScenes']}
    assert previous=={r['previousMissingSceneId'] for r in resolutions}
    row['acceptedDecision']={'by':'explicit current human user message','previousStatus':'PARTIAL',
        'decision':'PASS','record':str(decision),'recordSHA256':sha(decision),
        'acceptedEvidenceComposition':components,'previousMissingSceneResolutions':resolutions,
        'historicalFAILRetained':True,'publicN9EvidenceUsed':False}
    row['wholeTRReassessment']='EXPLICIT_USER_CLAUSE_ACCEPTANCE'
def resolution(scene,why,refs):
    return {'previousMissingSceneId':scene,'currentDisposition':'SATISFIED',
            'whySatisfied':why,'evidence':refs,'previousEntryRetained':True}

G=evidence('complete-gate-09/pre-attach-gate.json', ['source audit','binary audit','policy audit','independent unattached oracle'],
    'Fresh COMPLETE gate09/672: exact source/native/binary provenance, policy/Job and approved default19/probe20 descriptor/script/header isolation. Admission, not all-REAL_OS acceptance.')
A=evidence('closure-audit-03/result.json',['source audit','policy audit','hash/provenance audit'],
    'Ten current privacy/dataflow/fixed-interface checks, actual producer consistency and current invalid-PID host preflight;687 input records.')
F=evidence('closure-focused-07/manifest.json',['TEST_SEAM'],
    'Frozen final source and compile/link/binary hashes for five cases/2665 assertions, actual raw callback and no-target budget proof.')
M=evidence('closure-focused-07/model-test.log',['TEST_SEAM existing model'],
    'Final5/2665 PASS: unsupported bridge, immutable generated facts, exact raw byte limit and truthful terminal failure partition.')
R=evidence('closure-recovery-02/affected-regression.json',['TEST_SEAM existing normalized/model'],
    'Exact final model binary;30 existing cases/2092 assertions including binding64, normalized32MiB, driver/loss/classification negatives.')
RL=evidence('closure-recovery-02/affected-normalized-unit.log',['TEST_SEAM existing normalized/model'],
    'Actual30-case execution log; paired with exact binary and source from R/F.')
P=evidence('closure-focused-07/producer/result.json',['TEST_SEAM actual contained worker/pipe/Job and existing SessionModel'],
    'Actual default worker describe/stop/individual ACK/exit0, unsupported MODEL INPUT excluded before attach; closed model failed feeds same producer, only prior analysis.status changes.')
PR=evidence('closure-focused-07/producer/prior-observer-static.json',['actual generated static/Observer facts'],
    'Generated prior facts, not fake trace identity or normalized notices.')
PF=evidence('closure-focused-07/producer/final-prior-report.json',['TEST_SEAM final failure producer'],
    'JSON-equal to generated prior except analysis.status=partial; no new trace/public schema field.')
I=evidence('closure-focused-07/producer/invalid-preflight-producer.json',['REAL_OS invalid PID without attach','TEST_SEAM existing failure producer'],
    'Actual invalid-PID Observer diagnostics/identity Error kept; no identity/model/ready/window/event fabrication, overall failed with no facts. N9 CLI NOT_RUN.')
IV=evidence('closure-audit-03/invalid-pid/result.json',['REAL_OS invalid PID without attach'],
    'Exact current host09 command/hash; actual Windows NOT_OBSERVED/nativeError87, empty identity/evidence, no worker/wire/attach.')
U=evidence('closure-focused-07/producer/unavailable-producer.json',['TEST_SEAM actual fixed asset admission/failure producer'],
    'Real BACKEND_UNAVAILABLE exception before model/worker; immutable old facts and honest overall partial.')
T=evidence('closure-focused-07/producer/partial-producer.json',['TEST_SEAM existing SessionModel/failure producer'],
    'Existing partial/unconfirmed terminal and partition: attempted failed, recorded partial, unattempted excluded; accepted event/first receivedAt kept, no fake cleanup.')
W=evidence('tr031-handshake-recovery-01/focused-01/affected-wire-pipe-actual/result.json',['TEST_SEAM actual private pipe/frame/Job'],
    'Existing current malformed/UTF8/duplicate-key/overlong/nonce/duplicate/backward/gap/pipe-break negatives,9 fixed asset/descriptor guards; individual ACK protocol.')
Q=evidence('pump-proof-06/manifest.json',['TEST_SEAM actual shared private pipe/pump/ACK/pinned local backend'],
    'OLD cleanup FAIL/NEW120 frames120 separate ACKs within absolute3s; cap, bad ACK and expired/unconfirmed negatives PASS. No normalized fake input or historical native-stall repair claim.')
C=evidence('closure-focused-07/callback-test.log',['TEST_SEAM exact2s pinned-native cancellation and actual raw Frida callback/queue/poll'],
    '2000ms GCancellable, first cause immutable; actual SCRIPT_ERROR classification/sanitization, shared ownership/cleanup and no late-ACK revival. No real target attach in this seam.')
B=evidence('closure-focused-07/budget/result.json',['TEST_SEAM actual10s private-pipe/pump/Job/pinned-native watchdog'],
    'Actual10s preparing timeout,24 leases, individual ordered ACKs, TRACE_TIMEOUT; native close/deinit0ms, held worker exit0. No target or synthetic normalized notices.')
AQ=evidence('stage-audit-12/trace_agent_queue_tests.log',['TEST_SEAM actual fixed agent VM'],
    'Queue256 records/512KiB including in-flight, bounded flights/raw packets and honest loss/backpressure cases.')
AM=evidence('stage-audit-12/trace_agent_map_tests.log',['TEST_SEAM actual fixed agent VM'],
    '4096 active/historical maps and4097 rejection; bounded history, immutable budget/stop epoch and unknown caller.')
AS=evidence('stage-audit-12/result.json',['source audit','binary audit','policy audit','TEST_SEAM fixed agent'],
    'Current373-input stage binds queue/map/model sources and current no-target policy proofs; exact source/binary hashes, not complete admission by itself.')
MC=evidence(root/'tests/trace_tests.cpp',['source review of executed TEST_SEAM'],
    'Executed current case bodies: binding64 cap includes prior generations; duplicate free; normalized owned-buffer charge stops before32MiB, preserving earlier facts. Paired with R/RL, not source-only PASS.')
RC=evidence(root/'tests/trace_n8_closure_tests.cpp',['source review of executed TEST_SEAM'],
    'Final cumulative compact UTF8 raw16MiB charge with1279 accepted16776988 bytes, next13118 rejected, count20000 request cap; paired with F/M, not source-only PASS.')

# Each mutation below is the exact individual transition named by the user.
accept_details('TR-029',[
    component('Real invalid PID: NOT_OBSERVED/trace failed; no fake identity/event',[IV,I]),
    component('No usable old facts -> overall failed',[I,F,M])],
    [resolution('A-INVALID-PID-PROVENANCE','Actual current host command/binary/native diagnostics now persisted; final no-model error producer has no facts and failed overall. Original invalid-PID record unchanged.',[IV,I,F])])
rows['TR-029']['status']='PASS'

D64=evidence('tr030-denied-x64-01/result.json',['REAL_OS','independent owned-fixture oracle'],
    'Verified current identity/ticks/path/x64/held lease then actual registered backend ATTACH_DENIED, no retry/UAC/ACL repair; original worker08/host09/fixture exact hashes, business and held exit0.')
D86=evidence('tr030-denied-x86-01/result.json',['REAL_OS','independent owned-fixture oracle'],
    'Same genuine x64-host/x86-target verified identity/lease and actual denied attempt; unchanged initial owned DACL/business/held exit0. Not substituted by identity query failure.')
accept_details('TR-030',[
    component('Verified identity/lease and host attempt ledger before actual attach denial',[D64,D86]),
    component('No elevation/UAC/SeDebugPrivilege/permission retry/target ACL workaround',[G,A,D64,D86]),
    component('Keep static/Observer facts, overall partial; preflight identity failure counterexample',[P,PR,PF,T,I,F,M,R])],
    [resolution('B-DENIAL-FAILOPEN','Dual-arch real denial is preserved. Final shared producer proof on actual worker/model terminal changes only status in generated prior JSON; counterexamples preserve real identity Error and reject pre-attempt ATTACH_DENIED. Mixed REAL_OS + TEST_SEAM + audit, not all-REAL_OS.',[D64,D86,G,A,P,PR,PF,I,F,M])])
rows['TR-030']['status']='PASS'

accept_details('TR-033',[
    component('ARM/unknown model inputs reject trace without guessing architecture',[F,M,P,RC]),
    component('Keep generated static/Observer facts; no identity/ready/window/event fabrication',[P,PR,PF,I,M])],
    [resolution('A-UNSUPPORTED-BRIDGE','Current final tests bridge actual Observer unknown lease and explicit ARM64 model lease to ARCHITECTURE_UNSUPPORTED. Actual contained worker terminal for unsupported frozen MODEL INPUT excludes without native attach or trace facts; shared producer preserves old facts. This is not ARM hardware REAL_OS support.',[F,M,P,PR,PF,RC])])
rows['TR-033']['status']='PASS'

accept_details('TR-035',[
    component('Malformed/overlong/nonce/duplicate/backward/gap/pipe-break; strict sequence and individual ACK',[W,Q]),
    component('Actual raw Frida SCRIPT_ERROR callback; no raw description/stack leakage',[C,F,A]),
    component('Retained old facts, known lower bound/unknown loss, terminal ownership and no normalized-dedup loophole',[P,PR,PF,T,M,R,RL,Q,A])],
    [resolution('B-SCRIPT-ERROR-CALLBACK','Actual Frida-message callback enters existing bounded raw queue/engine poll, emits sanitized SCRIPT_ERROR and completes actual owned cleanup/late-ACK negative. Existing actual pipe/wire negatives and producer/model prefix/loss proofs complete the composition; no injected fake normalized error or target-stall root claim.',[W,Q,C,F,A,P,PR,PF,T,M,R,RL])])
rows['TR-035']['status']='PASS'

CP64=evidence('tr036-cancel-preparing-x64-01/result.json',['REAL_OS','independent owned-fixture oracle'],
    'Genuine preparing cancellation, current default08/fixture, actual controller02 unaffected branch; worker closure and held target exit0. Current03 execution not retroactively claimed.')
CP86=evidence('tr036-cancel-preparing-x86-01/result.json',['REAL_OS','independent owned-fixture oracle'],
    'Genuine x86 preparing cancellation and held exit0; current product hashes, original controller02 label retained.')
CR64=evidence('tr036-cancel-recording-x64-01/result.json',['REAL_OS','independent owned-fixture oracle'],
    'Genuine recording cancellation, honest partial and cleanup/worker/target held exit; original controller02 path reviewed unchanged.')
CR86=evidence('tr036-cancel-recording-x86-01/result.json',['REAL_OS','independent owned-fixture oracle'],
    'Genuine x86 recording cancellation, retained prefix and held exit0; no new recording/cancel attach.')
accept_details('TR-036',[
    component('Exact2s attempt and immutable cancellation cause',[C,F]),
    component('Actual10s preparing watchdog and worker close/deinit',[B,F]),
    component('Absolute stop+3s cleanup, complete/expired negatives and unconfirmed truth',[Q,R,RL,T]),
    component('Dual-arch real preparing/recording cancellation; targets continue',[CP64,CP86,CR64,CR86]),
    component('Unattempted excluded, attempted failed, recorded early-stop partial; preserved final facts',[T,P,PR,PF,F,M,R,RL])],
    [resolution('B-EXACT-BUDGETS','Actual exact2s native timer and actual10s private-pump watchdog now supplement existing absolute3s complete/expired cases and real dual-arch cancellation. Internal callback/native ownership closes/deinits; budgets unchanged. Does not establish historical native preparation root.',[C,B,F,Q,CP64,CP86,CR64,CR86]),
     resolution('B-FAILURE-PARTITION','Current existing SessionModel and final producer retain accepted prefix, immutable timeout/cancel and partial/unconfirmed state; all unattempted settle excluded, attempted-not-recording failed, recorded partial. No fake sessionStopped/coverage close or successful detach.',[T,F,M,R,RL,P])])
rows['TR-036']['status']='PASS'

S64=evidence('tr037-small-max-x64-02/result.json',['REAL_OS','independent fixture command/business/held-exit oracle'],
    'Sealed actual28 supported GetLocalTime calls/4 threads, maxEvents4, retained4, honest known/unknown loss, valid refs and target held OS exit0; controller02 exact unchanged normal branch.')
S86=evidence('tr037-small-max-x86-01/result.json',['REAL_OS','independent fixture command/business/held-exit oracle'],
    'Same sealed x86 small-max4/28 actual calls/retained4 and held exit0. No count1000 protocol expansion or re-execution.')
accept_details('TR-037',[
    component('High-rate actual GetLocalTime with small max-events',[S64,S86]),
    component('Queue/raw/in-flight/loss bounds, stop without silent drop',[AQ,Q,AS,R]),
    component('Cumulative compact raw16MiB and existing raw/event limits',[F,M,RC,R]),
    component('Host normalized owned-buffer32MiB seam',[R,RL,MC,AS]),
    component('Binding64 including retained generations and65th rejection',[R,RL,MC]),
    component('Map4096 active/history and4097 rejection',[AM,AS])],
    [resolution('A-TOTAL-RAW-BYTES','Final independent compact byte accounting accepts16776988 bytes/1279 entries and rejects next13118-byte record before16MiB, preserving prefix and known lower bound/unknown loss. Existing maxEvents20000 request boundary remains fixed. Sealed real maxEvents4 dual-arch oracle supplies actual workload coverage.',[F,M,RC,S64,S86]),
     resolution('A-RESOURCE-CLOSURE','Exact current agent/pump queue256/512KiB/in-flight/loss proofs plus executed normalized32MiB/binding64 cases and4096/4097 map proof now explicitly cross-referenced. No unlimited cache or silent cap bypass. Public revision4 appended JSON and N10 consolidated perf are not claimed here.',[AQ,Q,AS,R,RL,MC,AM])])
rows['TR-037']['status']='PASS'

accept_details('TR-047',[
    component('Privacy/dataflow fixed interface, no business/TZ/CommandLine/registry/remote/custom-agent/launcher/Adapter/V1',[A]),
    component('Fresh current binary/default19/probe20 TEST_ONLY isolation and policy provenance',[G,A])],
    [resolution('A-SAFETY-INTERFACE-CLOSURE','Dedicated current ten-check privacy/dataflow audit and gate09 exact embedded descriptor/script/header/binary isolation establish fixed19 default and approved fixed20 probe. No INTERNAL/test input leaks into default; no public scripts/addresses/remote/launcher/V1 interface. Levels are source/policy/binary audit, not all-REAL_OS.',[A,G])])
rows['TR-047']['status']='PASS'

# Existing four whole PASS decisions are retained, not regraded or replayed.
rows['TR-005']['acceptedDecision']={'decision':'PASS','by':'retained sealed current decision',
    'acceptedEvidenceComposition':[component('Current policy and genuine dual-arch denial',[G,A,D64,D86])],
    'historicalFAILRetained':True,'publicN9EvidenceUsed':False}
for tr in ['TR-031','TR-032','TR-034']:
    row=rows[tr]
    assert row['status']=='PASS'
    row['acceptedDecision']={'decision':'PASS','by':'retained sealed current decision',
        'acceptedEvidenceComposition':[component(row['formalRequirement']['text'],copy.deepcopy(row['evidence']))],
        'historicalFAILRetained':True,'publicN9EvidenceUsed':False}

mapping.update(kind='N8_EXPLICIT_USER_ACCEPTED_WHOLE_TR_MAPPING',phase='11_INDIVIDUAL_DECISIONS_PENDING_FINAL_CONSISTENCY',
    predecessor={'path':str(old_path),'sha256':sha(old_path)},
    userDecision={'path':str(decision),'sha256':sha(decision)},
    N8='NOT_COMPLETE',N9='NOT_STARTED',N7='COMPLETE_SEALED',
    statusChanges={'TR-029':'PARTIAL -> PASS','TR-030':'PARTIAL -> PASS','TR-033':'PARTIAL -> PASS',
                   'TR-035':'PARTIAL -> PASS','TR-036':'PARTIAL -> PASS','TR-037':'PARTIAL -> PASS','TR-047':'PARTIAL -> PASS'},
    priorMissingScenesRetained=True,newTargetAttach=False,wholeTRStateChanged=True,
    statuses={'PASS':11},currentOutstandingAction='Final closure consistency, then completion/checkpoint/push/clean-sync; N9 not started before that.',
    completionRule='Only final consistency PASS permits separate completion record/status update/checkpoint/push. No public N9 evidence used.')
mapping.pop('currentMandatoryFAIL',None);mapping.pop('currentMandatoryBLOCKED',None)
mapping['priorOrderedRemainingWork']=copy.deepcopy(old.get('orderedRemainingWork',[]))
mapping['orderedRemainingWork']=['Final closure consistency','N8 COMPLETE record/status/checkpoint/push','Verify local/origin/remote and clean state before N9']
# Previous map records remain copied as historical observations; the current
# acceptedDecision alone supplies the new per-TR disposition.
mapping['assets']['gate']={'path':str(base/'complete-gate-09/pre-attach-gate.json'),
    'sha256':sha(base/'complete-gate-09/pre-attach-gate.json'),'status':'PASS','completeness':'COMPLETE','verifiedInputs':672}
(out/'closure-map.json').write_text(json.dumps(mapping,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
lines=['# Explicit N8 whole-TR clause acceptance —2026-10-02','',
    'User individually accepted TR029/030/033/035/036/037/047. Existing005/031/032/034 PASS retained. Formal S1.2/amendment unchanged. N8 completion awaits final consistency; N9 NOT_STARTED. No new attach/build/test/source change.', '',
    'Prior maps and missing-scene entries remain immutable; this new map preserves each previous entry and records why it is now satisfied. Mixed REAL_OS/TEST_SEAM/audit evidence is never labeled all-REAL_OS. Public N9 CLI/revision4 is NOT_RUN.', '',
    '| TR | Explicit current decision | Source |','|---|---|---|']
for row in mapping['TRs']:
    lines.append(f"| {row['id']} | {row['status']} | {row['acceptedDecision']['by']} |")
for row in mapping['TRs']:
    lines.extend(['',f"## {row['id']}",'',row['formalRequirement']['rawRow'],''])
    for part in row['acceptedDecision']['acceptedEvidenceComposition']:
        lines.append('- Formal clause: '+part['formalClausePart'])
        for e in part['evidence']:
            rel=Path(e['path']).relative_to(root).as_posix()
            link=Path(os.path.relpath(e['path'],out)).as_posix()
            text=e.get('proves',e.get('observed',''))
            lines.append(f"  - [{rel}]({link}) — {', '.join(e['levels'])}. {text} SHA256 `{e['sha256']}`.")
    for r in row['acceptedDecision'].get('previousMissingSceneResolutions',[]):
        lines.extend(['',f"Previous missing scene `{r['previousMissingSceneId']}`: SATISFIED. {r['whySatisfied']}"])
    lines.append('\nHistorical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.')
lines.extend(['','## Boundaries','',
    'Current gate09/672, default08/probe08/host09/controller03/fixtures unchanged. Old controller02 executions remain labeled02 and are reused only on reviewed unchanged paths. TR03110/10, TR037 small-max and N7 are sealed. No source/tool/test drift, native rebuild, attach, timeout/queue/cap/worker/ACK/Job/privilege/ACL/native-init/schema/contract/amendment/threshold changes.', '',
    'All historical FAIL/UNKNOWN records retained: regression07 partialx2/root UNKNOWN, compilers, TR028x2/native preparation, original ACK-backpressure defect, old TR031/037 controller failures, original gate FAILs, system-UCRT lifecycle BLOCKED/historical FAIL. New accepted matrix does not determine the historical native stall root.', '',
    'N9 public trace CLI/revision4 serializer/validator/findings/exit-code integration and N10 consolidated gates remain NOT_RUN. This is the N8 package acceptance composition, not a whole V0.3 or all-REAL_OS declaration.', '',
    'Final consistency result and separate completion record are required before N8 COMPLETE/checkpoint/push/clean-sync. The previous rejected uniform patch is not applied.'])
(out/'closure-map.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
print(json.dumps({'individualDecisions':{tr:rows[tr]['status'] for tr in rows},'N8':mapping['N8'],'N9':'NOT_STARTED'}))
