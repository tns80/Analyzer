"""Final N8 documentation/evidence integrity only. No tests/build/attach.
This does not turn a gate into a TR decision; the seven decisions are from
the human user and have individual formal/evidence/resolution records.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

root=Path(__file__).resolve().parents[4]
base=root/'artifacts/v0.3/n8-20261001'
out=Path(__file__).resolve().parent
baseline='76976512e95eb2a9aa2c94cd22fc45d45e4570db'
records={}
result={'kind':'N8_FINAL_CLOSURE_CONSISTENCY','status':'FAIL','targetAttach':'NOT_RUN',
        'nativeRebuild':'NOT_RUN','productToolTestSourceChanged':False,'N8CompletionAuthorizedByThisCheck':False}
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def read(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def verify(path,expected=None):
    path=Path(path).resolve();value=sha(path)
    assert expected is None or value==expected,'HASH_MISMATCH: '+str(path)
    records[str(path)]={'path':str(path),'sha256':value}
    return path
def refs(value):
    if isinstance(value,dict):
        if isinstance(value.get('path'),str) and isinstance(value.get('sha256'),str):verify(value['path'],value['sha256'])
        for child in value.values():refs(child)
    elif isinstance(value,list):
        for child in value:refs(child)
def check_manifest(path):
    value=read(path);verify(path)
    assert value['status']=='PASS',str(path)
    for r in value['inputs']:verify(r['path'],r['sha256'])
    return value
def original_bytes(relative):
    return subprocess.check_output(['git','show',baseline+':'+relative],cwd=root)
def retain(relative):
    path=root/relative
    assert path.read_bytes()==original_bytes(relative),'HISTORICAL_BYTES_CHANGED: '+relative
    verify(path)
    return {'path':str(path),'sha256':sha(path),'sameAsCheckpoint':baseline}

try:
    assert subprocess.check_output(['git','branch','--show-current'],cwd=root,text=True).strip()=='v0.3-s1.2'
    mapping_path=verify(out/'closure-map.json');mapping=read(mapping_path)
    previous=read(base/'current-closure-map-02/closure-map.json')
    rows={r['id']:r for r in mapping['TRs']};prior={r['id']:r for r in previous['TRs']}
    mandatory={'TR-005','TR-029','TR-030','TR-031','TR-032','TR-033','TR-034','TR-035','TR-036','TR-037','TR-047'}
    assert set(rows)==mandatory and len(mapping['TRs'])==11
    accepted={'TR-029','TR-030','TR-033','TR-035','TR-036','TR-037','TR-047'}
    assert set(mapping['statusChanges'])==accepted
    formal=(root/'V0.3_ACCEPTANCE_TESTS.md').read_text(encoding='utf-8')
    refs(mapping)
    decisions={}
    remaining=[]
    for tr in sorted(mandatory):
        row=rows[tr];decision=row['acceptedDecision']
        assert row['status']==decision['decision']=='PASS',tr
        assert row['formalRequirement']==prior[tr]['formalRequirement'],tr
        assert row['formalRequirement']['rawRow'] in formal,tr
        assert row['missingMinimumScenes']==prior[tr]['missingMinimumScenes'],tr
        assert decision['historicalFAILRetained'] and decision['publicN9EvidenceUsed'] is False,tr
        assert decision['acceptedEvidenceComposition'],tr
        levels=set();count=0
        for component in decision['acceptedEvidenceComposition']:
            assert component['formalClausePart'] and component['evidence'],tr
            for e in component['evidence']:
                verify(e['path'],e['sha256']);assert e['levels'],tr
                assert e.get('proves',e.get('observed','')),tr
                assert '/n9' not in Path(e['path']).as_posix().lower(),tr
                levels.update(e['levels']);count+=1
        expected={s['id'] for s in row['missingMinimumScenes']}
        resolutions=decision.get('previousMissingSceneResolutions',[])
        assert expected=={r['previousMissingSceneId'] for r in resolutions},tr
        for r in resolutions:
            assert r['currentDisposition']=='SATISFIED' and r['previousEntryRetained'],tr
            assert r['whySatisfied'] and r['evidence'],tr
        if tr in accepted:
            assert decision['by']=='explicit current human user message' and prior[tr]['status']=='PARTIAL',tr
            verify(decision['record'],decision['recordSHA256'])
        else:assert prior[tr]['status']=='PASS',tr
        decisions[tr]={'status':'PASS','referenceCount':count,'actualEvidenceLevels':sorted(levels),
                       'previousMissingScenesRetainedAndSatisfied':sorted(expected),'noPublicN9Evidence':True}
    assert not remaining

    gate_path=base/'complete-gate-09/pre-attach-gate.json'
    gate=check_manifest(gate_path)
    assert gate['completeness']=='COMPLETE' and len(gate['inputs'])==672
    assert gate['realAttach']=='NOT_RUN' and gate['defaultTestIsolation']=='PASS'
    assert gate['sourceBinaryPolicyProvenance']=='PASS'
    assert gate['limits']=={'slots':4,'attemptMs':2000,'preparingMs':10000,'cleanupMs':3000,'maxTargets':16,'queueRecords':256,'queueBytes':524288}
    assert gate['rootCauseHistoricalPartial']==gate['historicalPreparationRoot']=='UNKNOWN'
    assert gate['legacySystemUcrtLifecycle']=='BLOCKED_HISTORICAL_FAIL_RETAINED'
    checked_inputs=set(records)
    assets=mapping['assets'];asset_proofs={}
    for label in ['defaultWorker','probeWorker','bringupHost','controller']:
        a=assets[label];verify(a['manifest'],a['manifestSHA256']);verify(a['binary']['path'],a['binary']['sha256'])
        assert a==previous['assets'][label],label
        assert str(Path(a['binary']['path']).resolve()) in checked_inputs,label
        manifest=read(a['manifest']);refs(manifest)
        asset_proofs[label]=a['binary']
    for item in assets['fixtures']:
        verify(item['path'],item['sha256'])
    verify(assets['productAnalyzer']['path'],assets['productAnalyzer']['sha256'])
    assert assets['fixtures']==previous['assets']['fixtures']
    assert assets['productAnalyzer']==previous['assets']['productAnalyzer']
    assert gate['agentIsolationProofs']['worker']['binarySHA256']==assets['defaultWorker']['binary']['sha256']
    assert gate['agentIsolationProofs']['probe-worker']['binarySHA256']==assets['probeWorker']['binary']['sha256']
    assert gate['testOnlyController']['sha256']==assets['controller']['binary']['sha256']
    assert gate['agentIsolationProofs']['worker']['profileEntries']==19
    assert gate['agentIsolationProofs']['probe-worker']['profileEntries']==20
    assert gate['agentIsolationProofs']['probe-worker']['variant']=='N5_TEST_ONLY_LIFECYCLE'
    gate_docs=[i['path'] for i in gate['inputs'] if any(s in i['path'] for s in ['IMPLEMENTATION_STATUS','HANDOFF','closure-map','progress.md','recovery-state'])]
    assert not gate_docs,'DOC_GATE_INPUT_REBIND_REQUIRED: '+str(gate_docs)

    for relative in ['closure-focused-07/manifest.json','closure-audit-03/result.json','stage-audit-12/result.json']:
        check_manifest(base/relative)
    focused=read(base/'closure-focused-07/manifest.json')
    assert all(r['exitCode']==0 for r in focused['tests'])
    for b in focused['builds']:verify(b['binary']['path'],b['binary']['sha256'])
    actual=read(base/'closure-focused-07/producer/result.json')
    assert actual['status']=='PASS' and actual['snapshotIsFinal'] and actual['workerExitCode']==0
    assert actual['traceStatus']=='failed' and actual['overallAnalysisStatus']=='partial' and actual['oldFactsUnchanged']
    before=read(base/'closure-focused-07/producer/prior-observer-static.json')
    after=read(base/'closure-focused-07/producer/final-prior-report.json')
    before['analysis']['status']='partial';assert after==before and 'trace' not in after
    for name in ['invalid-preflight-producer','unavailable-producer','partial-producer']:
        x=read(base/f'closure-focused-07/producer/{name}.json')
        assert x['status']=='PASS' and x['revision4CLI']=='NOT_RUN'
    raw_pipe=read(base/'tr031-handshake-recovery-01/focused-01/affected-wire-pipe-actual/result.json')
    assert raw_pipe['status']=='PASS' and all(r['status']=='PASS' for r in raw_pipe['cases'])
    assert raw_pipe['fixedAssetGuards']['status']=='PASS' and raw_pipe['fixedAssetGuards']['cases']==9
    pump=read(base/'pump-proof-06/manifest.json')
    assert pump['status']=='PASS' and all(r['assertions']=='PASS' for r in pump['tests'])
    assert next(r for r in pump['tests'] if r['name']=='new-identical-latency')['acks']==120
    tr031=read(base/'tr031-handshake-recovery-01/acceptance-mapping.json')
    assert tr031['TR031']=='PASS_CURRENT_BOUNDED_MATRIX' and tr031['mandatoryCells']==10
    for row in tr031['results']:
        assert row['status']=='PASS';verify(row['path'],row['resultSHA256'])

    # Source/tool/test/native/policy and old artifact bytes stay unchanged.
    forbidden=subprocess.check_output(['git','diff',baseline,'--name-only','--','src','tests','tools','third_party','CMakeLists.txt','REPORT_CONTRACT.md','V0.3_IMPLEMENTATION_SPEC.md','V0.3_ACCEPTANCE_TESTS.md','V0.3_EXECUTION_PLAN.md'],cwd=root,text=True).splitlines()
    assert not forbidden,'SOURCE_DRIFT: '+str(forbidden)
    artifact_changes=subprocess.check_output(['git','diff',baseline,'--name-only','--','artifacts/v0.3'],cwd=root,text=True).splitlines()
    assert not artifact_changes,'OLD_ARTIFACT_CHANGED: '+str(artifact_changes)
    history_paths=[
        'artifacts/v0.3/n8-20261001/regression-07.xml',
        'artifacts/v0.3/n8-20261001/regression-07.log',
        'artifacts/v0.3/n8-20261001/regression-build-07.log',
        'artifacts/v0.3/n8-20261001/pre-attach-gate.json',
        'artifacts/v0.3/n7-multiprocess-20260930/budget-x64/result.json',
        'artifacts/v0.3/n7-recovery-20261001/budget-x64/result.json',
        'artifacts/v0.3/n8-20261001/pump-proof-06/manifest.json',
        'artifacts/v0.3/n8-20261001/tr031-root-before-prepare-x64-01/result.json',
        'artifacts/v0.3/n8-20261001/tr037-small-max-x64-01/result.json',
        'artifacts/v0.3/n5-native-feasibility-20260930/review-result.json',
        'artifacts/v0.3/n5-native-feasibility-20260930/requirement-backend-conflict.md',
        'N7_HANDOFF.md',
        'artifacts/v0.3/n7-exit-evidence-20261001/acceptance.json']
    history=[retain(path) for path in history_paths]
    # CTest XML records one failed RUNTIME group; its unit log contains the
    # historical two unexpected partial assertions. Never relabel it PASS.
    old_xml=ET.parse(base/'regression-07.xml').getroot()
    assert len(old_xml.findall('.//failure'))==1
    assert any(t.get('name')=='RUNTIME-UNIT' and t.find('failure') is not None for t in old_xml.findall('.//testcase'))
    for rel in ['artifacts/v0.3/n7-multiprocess-20260930/budget-x64/result.json',
                'artifacts/v0.3/n7-recovery-20261001/budget-x64/result.json',
                'artifacts/v0.3/n8-20261001/tr031-root-before-prepare-x64-01/result.json',
                'artifacts/v0.3/n8-20261001/tr037-small-max-x64-01/result.json']:
        assert read(root/rel)['status']=='FAIL',rel
    assert read(base/'pre-attach-gate.json')['status']=='FAIL'
    assert read(root/'artifacts/v0.3/n5-native-feasibility-20260930/review-result.json')['N5']=='BLOCKED'
    assert 'COMPLETE' in (root/'N7_HANDOFF.md').read_text(encoding='utf-8')
    verify(out/'user-decision.md');verify(Path(__file__))
    result.update(status='PASS',mandatoryTRs=decisions,mandatoryCount=11,mandatoryPASS=11,
        remainingMandatoryGaps=remaining,currentAssets=asset_proofs,fixturesVerified=len(assets['fixtures']),
        gate09={'path':str(gate_path),'sha256':sha(gate_path),'status':'PASS','completeness':'COMPLETE','inputsVerified':672},
        changedClosureDocumentsInGateInputs=gate_docs,evidenceIntegrityRebindNeeded=False,
        historicalRecords=history,historicalFailuresRetained=True,N7='COMPLETE_SEALED',
        N9='NOT_STARTED',noN9EvidenceUsedAsN8=True,oldTrackedArtifactsChanged=[],
        N8CompletionAuthorizedByThisCheck=True)
finally:
    result['inputs']=list(records.values())
    (out/'consistency-result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:result[k] for k in ['status','mandatoryCount','mandatoryPASS','remainingMandatoryGaps','N7','N9','evidenceIntegrityRebindNeeded']}))
