"""Close evidence only. Does not build, attach, stage, commit or push."""
import hashlib
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[2]
def git(*args):
    return subprocess.check_output(['git',*args],cwd=ROOT,text=True,encoding='utf-8',errors='strict').strip()
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def load(path): return json.loads(path.read_text(encoding='utf-8-sig'))
branch=git('branch','--show-current')
head=git('rev-parse','HEAD')
tracking=git('rev-parse','origin/v0.3-s1.2')
remote=git('ls-remote','origin','refs/heads/v0.3-s1.2').split()[0]
assert branch=='v0.3-s1.2' and head==tracking==remote=='ec0f5c6b6d50920b8a1486c6d17bfc385687c0ae'
check=subprocess.run(['git','diff','--check'],cwd=ROOT,capture_output=True,text=True)
assert check.returncode==0,check.stdout+check.stderr
status=git('status','--short')
(OUT/'closing-git.txt').write_text('branch='+branch+'\nHEAD='+head+'\noriginTracking='+tracking+'\nremoteHead='+remote+'\n\n'+status+'\n\n'+git('diff','--stat')+'\n',encoding='utf-8')
(OUT/'tracked-diff.patch').write_bytes(subprocess.check_output(['git','diff','--binary'],cwd=ROOT))
gate=load(OUT/'pre-attach-gate.json')
assert gate['status']=='PASS'
for item in gate['inputs']: assert sha(Path(item['path']))==item['sha256'],item['path']
suite=ET.parse(OUT/'regression/ctest-results.xml').getroot()
assert suite.attrib['tests']=='9' and suite.attrib['failures']=='0' and suite.attrib['skipped']=='0'
oracle=load(OUT/'oracle-unattached-final/result.json')
assert oracle['status']=='PASS' and len(oracle['cases'])==144
names=['smoke-x64','smoke-x86','full-first-x64','full-ucrt-first-x64','full-ucrt-first-x86','lifecycle-first-x64','lifecycle-x64-module-timing','bootstrap-stage-x64']
runs=[]
for name in names:
    path=OUT/name/'result.json';value=load(path)
    assert value['targetExitCode']==0
    runs.append({'path':str(path.relative_to(ROOT)),'sha256':sha(path),'status':value['status'],
                 'workerSha256':value['workerSha256'],'hostSha256':value['hostSha256'],'targetNaturalExitCode':0})
assert sum(r['status']=='PASS' for r in runs)==6 and sum(r['status']=='FAIL' for r in runs)==2
session=load(OUT/'bootstrap-stage-x64/session/result.json')
assert session['bootstrapFacts']['beforeIdentity']=={'ucrt':True,'dbghelp':False}
paths=set(git('diff','--name-only').splitlines())|set(git('ls-files','--others','--exclude-standard').splitlines())
assert not any(p.startswith('third_party/') for p in paths)
assert not any(p in {'REPORT_CONTRACT.md','V0.3_IMPLEMENTATION_SPEC.md','V0.3_ACCEPTANCE_TESTS.md','V0.3_EXECUTION_PLAN.md','V0.3_REPORT_CONTRACT_PROPOSAL.md'} for p in paths)
records=[]
for relative in sorted(paths):
    path=ROOT/relative
    if path==OUT/'closing-manifest.json':continue
    assert path.is_file(),relative
    records.append({'path':relative,'bytes':path.stat().st_size,'sha256':sha(path)})
result={'kind':'N5_BLOCKED_EVIDENCE_CLOSURE','status':'BLOCKED','evidenceIntegrity':'PASS',
        'branch':branch,'HEAD':head,'originTrackingHEAD':tracking,'remoteHEAD':remote,'workingTree':'DIRTY_N5_PARTIAL',
        'checkpointCreated':False,'pushed':False,'N2':'COMPLETE','N3A':'COMPLETE','N3B':'COMPLETE','N4':'COMPLETE',
        'PB001Through008':'PASS','N5':'BLOCKED','N6':'NOT_STARTED',
        'thresholdFreezeId':'V03-S1.2-N4-20260929-01','thresholdFreezeSha256':sha(ROOT/'artifacts/v0.3/n4-freeze-20260929/threshold-freeze.md'),
        'preAttachGateSha256':sha(OUT/'pre-attach-gate.json'),'preAttachInputsRevalidated':len(gate['inputs']),
        'regressionGroupsPassed':9,'independentUnattachedCasesPassed':144,'realSessions':runs,
        'blocker':'Native agent eager system-DLL import graph loads UCRT before script; required real missing/late/unload/reload cannot pass with current locked assets.',
        'acceptanceMapping':'artifacts/v0.3/n5-20260930/acceptance-mapping.md','handoff':'V0.3_N5_HANDOFF.md',
        'records':records,'manifestExcludes':'This JSON only, to avoid a self-referential hash. Ignored build binary hashes are recorded in the unchanged pre-attach/native manifests.'}
(OUT/'closing-manifest.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print('BLOCKED closure saved;',len(gate['inputs']),'pre-attach hashes still match;',len(records),'changed/new file hashes; HEAD=remote; no commit/push/attach')
