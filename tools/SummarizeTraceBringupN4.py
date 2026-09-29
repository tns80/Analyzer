"""Validate executed minimal N4 evidence; never turn execution into frozen budgets."""
import hashlib,json,platform,xml.etree.ElementTree as ET
from pathlib import Path

root=Path(__file__).resolve().parent.parent
ev=root/'artifacts/v0.3/n4-20260929'
evidence=[]
def load(path):
    path=root/path
    evidence.append({'path':str(path.relative_to(root)).replace('\\','/'),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    return json.loads(path.read_text(encoding='utf-8-sig'))
def read(name):return load(Path('artifacts/v0.3/n4-20260929')/name)

n2=load(Path('artifacts/v0.3/n2-20260928-115320/n2-result.json'))
n3a=load(Path('artifacts/v0.3/n3a-20260928/n3a-result.json'))
n3b=load(Path('artifacts/v0.3/n3b-20260928/n3b-result.json'))
assert n2['Status']=='PASS' and n3a['Status']=='PASS' and n3b['status']=='PASS'
tree=ET.parse(ev/'handshake-tests/tests.xml')
assert all(int(s.get('failures','0'))==0 and int(s.get('errors','0'))==0 for s in tree.iter('testsuite'))
assert len(list(tree.iter('testcase')))>=9
evidence.append({'path':'artifacts/v0.3/n4-20260929/handshake-tests/tests.xml','sha256':hashlib.sha256((ev/'handshake-tests/tests.xml').read_bytes()).hexdigest()})
cases=[]
for arch in ('x64','x86'):
    for caller in ('exe','dll'):
        name=f'{arch}-caller-{caller}-rva';r=read(name+'/result.json');s=read(name+'/session/result.json')
        assert r['status']=='PASS' and r['callerRvaOracle']['status']=='PASS' and r['targetExitCode']==0
        assert s['status']=='PASS' and s['sameLeaseBeforeAttach'] and s['sameLeaseAfterDetach'] and len(s['events'])==1
        assert s['cleanup']['cleanupStatus']=='complete'
        cases.append({'case':name,'status':'PASS','source':'REAL_OS_CONTROLLED_FIXTURE','worker':r['worker'],'host':r['host'],'fixture':r['fixture']})
    for fault in ('nonce','ticks','path','arch'):
        name=f'{arch}-handshake-{fault}';r=read(name+'/result.json')
        assert r['status']=='PASS' and r['backendError']['code']=='TARGET_IDENTITY_MISMATCH' and r['backendError']['stage']=='identity'
        assert r['finalTargetExitCode']==0
        cases.append({'case':name,'status':'PASS','source':r['kind'],'workerSha256':r['workerSha256'],'hostSha256':r['hostSha256'],'fixtureSha256':r['fixtureSha256']})
for kind in ('normal','fault-nonce','fault-ticks','fault-path','fault-arch'):
    r=read('no-target-'+kind+'.json');assert len(r['results'])==7 and all(c['status']=='PASS' for c in r['results'])
    cases.append({'case':'no-target-'+kind,'status':'PASS','source':r['kind'],'workerSha256':r['sha256'],'count':7})
measurements=[]
for arch in ('x64','x86'):
    r=read(f'{arch}-resources-02/result.json')
    assert r['executionStatus']=='PASS' and r['targetExitCode']==0 and len(r['hostCycles']['cycles'])==20
    m=r['measurements'];delta=m['hostHandlesAfter20']-m['hostHandlesBefore']
    measurements.append({'architecture':arch,'execution':'PASS','workerSha256':r['workerSha256'],'hostSha256':r['hostSha256'],
        'fixtureSha256':r['fixtureSha256'],'measurements':{k:v for k,v in m.items() if k!='workerSamples'},
        'coldHandleDelta':delta,'provisionalColdHandleBudget':2,'provisionalColdHandleResult':'PASS' if delta<=2 else 'FAIL',
        'postFirstHandleSeries':[c['after']['handles'] for c in r['hostCycles']['cycles']],
        'formalPerformanceAcceptance':'NOT_RUN'})
diagnostic=read('handle-controls-01/worker20/own-handles.json')
assert diagnostic['realAttach']=='NOT_RUN'
for phase in ('before','after1','after2'):assert diagnostic[phase]['enumerated']==diagnostic[phase]['reported']['handles']
for path in ('audit-normal-02/incremental-gate.json','worker-controls-01/result.json','input-controls-01/result.json'):
    assert read(path)['status']=='PASS'
blocked=any(m['provisionalColdHandleResult']=='FAIL' for m in measurements)
assert blocked, 'This review record must be reconsidered if measured facts change.'
result={'package':'V03-N4','status':'BLOCKED','platform':platform.platform(),'baselineCheckpoint':'be37b35',
    'reason':'PB minimal functional closure passed; cold-start handle growth exceeds provisional <=2. Threshold measurement/adjustment requires review, not a silent PASS.',
    'pb':[{'id':f'PB-{i:03}','status':'PASS','evidencePackage':'N2' if i==1 else 'N3A + N4 incremental audit' if i==2 else 'N3B + N4 minimal REAL_OS oracles'} for i in range(1,9)],
    'cases':cases,'resourceMeasurements':measurements,'evidence':evidence,
    'thresholdFreeze':'BLOCKED','fullN4NormalizedExpansion':'NOT_RUN','N5':'NOT_RUN','fullTRAcceptance':'NOT_RUN','V03Complete':False,
    'next':'Review threshold-freeze-review.md; retain cold data. No N5/full profile before an approved measurement definition, fresh validation and actual threshold freeze.'}
(ev/'n4-result.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({'package':result['package'],'status':result['status'],'PB':'8/8 PASS','thresholdFreeze':'BLOCKED','N5':'NOT_RUN'},indent=2))
