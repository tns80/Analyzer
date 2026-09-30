"""Evidence integrity closure, no build/tests/attach/stage/commit/push."""
import hashlib
import json
from pathlib import Path
import subprocess
from datetime import datetime, timezone

OUT=Path(__file__).resolve().parent
ROOT=OUT.parents[2]
PREVIOUS=ROOT/'artifacts/v0.3/n5-20260930'
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def read(path):return json.loads(path.read_text(encoding='utf-8-sig'))
def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT,text=True,encoding='utf-8').strip()
baseline=read(PREVIOUS/'closing-manifest.json')
allowed={'V0.3_IMPLEMENTATION_STATUS.md','V0.3_N5_HANDOFF.md'}
preserved=[]
for row in baseline['records']:
    if row['path'] in allowed:continue
    path=ROOT/row['path'];assert sha(path)==row['sha256'],row['path'];preserved.append(row['path'])
gate=read(PREVIOUS/'pre-attach-gate.json')
for row in gate['inputs']:assert sha(Path(row['path']))==row['sha256'],row['path']
native=read(PREVIOUS/'native/validated-build-manifest.json')
for row in native['records']:assert sha(ROOT/row['path'])==row['sha256'],row['path']
source=read(OUT/'review-source-lock.json')
for row in source['records']:
    if row['status']=='PASS':assert sha(OUT/'review-source'/row['path'])==row['sha256']
graph=read(OUT/'precise-import-graph.json')
for arch in graph['architectures']:
    assert sha(Path(arch['agent']))==arch['agentSha256']
    for row in arch['nodes'].values():assert sha(Path(row['path']))==row['sha256']
    assert len(arch['normalImports'])==9 and not arch['delayImports']
    assert {c['directImport'].lower() for c in arch['crtChains']}=={'shlwapi.dll','dnsapi.dll','ws2_32.dll','user32.dll','shell32.dll','ole32.dll'}
chain=read(OUT/'compiled-startup-chain.json')
assert len(chain['records'])==10
for row in chain['records']:
    assert sha(ROOT/row['report'])==row['reportSha256'] and row['calls']
for name in ['extracted-objects.json','inputs.json']:
    records=read(OUT/'object-review'/name)['records']
    for row in records:
        for key in ['library','object','report']:
            if key in row and key+'Sha256' in row:assert sha(Path(row[key]))==row[key+'Sha256']
for row in read(OUT/'initializer-objects.json')['records']:
    for key in ['library','object','report']:assert sha(Path(row[key]))==row[key+'Sha256']
    assert not row['DllMainSymbolPresent']
recipe=read(OUT/'candidate-link-review.json')
assert not recipe['changedNativeAssets'] and not recipe['targetAttach']
for row in recipe['inputs']:assert sha(Path(row['path']))==row['sha256']
for row in recipe['candidates']:assert row['status']=='BLOCKED' and row['buildStatus']=='NOT_RUN'
for row in read(OUT/'actual-link-inputs.json')['records']:
    assert sha(Path(row['build'])/'build.ninja')==row['buildNinjaSha256']
    assert sha(Path(row['commands']))==row['commandsSha256']
assert git('branch','--show-current')=='v0.3-s1.2'
head=git('rev-parse','HEAD');remote=git('ls-remote','origin','refs/heads/v0.3-s1.2').split()[0]
assert head==remote==git('rev-parse','origin/v0.3-s1.2')==baseline['HEAD']
check=subprocess.run(['git','diff','--check'],cwd=ROOT,capture_output=True,text=True);assert check.returncode==0,check.stdout+check.stderr
(OUT/'git-state.txt').write_text('HEAD='+head+'\nremote='+remote+'\n'+git('status','--short')+'\n',encoding='utf-8')
files=[p for p in OUT.rglob('*') if p.is_file() and p!=OUT/'review-result.json']
result={'kind':'N5_NATIVE_INITIALIZATION_FEASIBILITY_REVIEW','recordedAt':datetime.now(timezone.utc).isoformat(),
        'evidenceIntegrity':'PASS','conclusion':'REQUIREMENT_BACKEND_CONFLICT','N5':'BLOCKED','N6':'NOT_STARTED',
        'candidateBuild':'NOT_RUN_STATIC_PREREQUISITE_CONTRADICTION','candidateAdopted':False,'newTargetAttachCount':0,
        'nativeAssetsChanged':False,'productSourceChangedThisReview':False,'sourcePolicyToolchainContractThresholdChanges':False,
        'newCheckpoint':False,'push':False,'branch':'v0.3-s1.2','HEAD':head,'remoteHEAD':remote,'workingTree':'DIRTY_N5_PRESERVED',
        'previousChangedOrNewFilesPreserved':len(preserved),'previousPreAttachHashesPreserved':len(gate['inputs']),
        'nativeManifestHashesPreserved':len(native['records']),
        'decisiveProof':'Both pinned SDK object sets retain GDBus initialization -> GSocket type prelude -> networking init -> WSAStartup before JS. Current WS2_32 normal imports require UCRT; ordinary delayed imports cannot change this necessity.',
        'report':str((OUT/'feasibility-review.md').relative_to(ROOT)),'conflictReview':str((OUT/'requirement-backend-conflict.md').relative_to(ROOT)),
        'documents':[{'path':p,'sha256':sha(ROOT/p)} for p in sorted(allowed)],
        'files':[{'path':str(p.relative_to(ROOT)),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(files)],
        'limit':'This review result excludes its own hash. Existing test/PB acceptance was not re-executed; integrity checks do not create new REAL_OS or lifecycle PASS.'}
(OUT/'review-result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print('Review closed: conflict established; old',len(preserved),'file hashes,',len(gate['inputs']),'gate hashes and',len(native['records']),'native manifest hashes unchanged; no attach/build/commit/push')
