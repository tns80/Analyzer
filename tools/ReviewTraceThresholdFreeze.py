"""Independent raw-evidence review; does not import the execution driver's rules."""
import hashlib,json,statistics,platform
from pathlib import Path

root=Path(__file__).resolve().parent.parent
ev=root/'artifacts/v0.3/n4-freeze-20260929'
evidence={}
def read(path):
    path=path.resolve();data=path.read_bytes()
    evidence[str(path.relative_to(root)).replace('\\','/')]=hashlib.sha256(data).hexdigest()
    return json.loads(data.decode('utf-8-sig'))
def lines(path):
    data=path.read_bytes();evidence[str(path.relative_to(root)).replace('\\','/')]=hashlib.sha256(data).hexdigest()
    return [json.loads(s) for s in data.decode('utf-8-sig').splitlines()]
def trend(values):
    x=list(range(len(values)));slope=statistics.linear_regression(x,values).slope
    r2=statistics.correlation(x,values)**2 if len(set(values))>1 else 0
    monotonic=all(values[i]>=values[i-1] for i in range(1,len(values))) and values[-1]>values[0]
    assert not monotonic and not(slope>0 and r2>=.8),'positive retained-resource trend'
    return {'slopePerCycle':slope,'rSquared':r2,'series':values}
def session(path,ready,count,host_hash,worker_hash):
    r=read(path/'result.json');assert r['status']=='PASS' and r['workerSha256']==worker_hash
    assert r['sameLeaseBeforeAttach'] and r['sameLeaseAfterDetach'] and r['targetAliveAfterDetach'] and r['workerExitCode']==0
    assert r['cleanup']['cleanupStatus']=='complete' and r['loss']['droppedKnown']==0 and not r['loss']['lossUnknown']
    assert len(r['events'])==count and r['identity']['pid']==ready['pid'] and r['identity']['creationTimeTicks']==ready['creationTimeTicks']
    for index,event in enumerate(r['events'],1):
        assert event['pid']==ready['pid'] and event['sequence']==str(index) and event['architecture']==ready['architecture']
        assert event['bindingId']==r['binding']['bindingId'] and event['processEvidenceId']==r['identity']['processEvidenceId']
    frames=lines(path/'wire.jsonl')
    registered=next(i for i,f in enumerate(frames) if f['direction']=='host-worker' and f['frame']['opcode']=='ack' and 'bindingId' in f['frame']['body'])
    first_event=next(i for i,f in enumerate(frames) if f['frame']['opcode']=='eventBatch')
    assert registered<first_event
    assert sum(f['frame']['opcode']=='attachAttemptStarted' for f in frames)==1
    return r

record={'status':'FAIL','scope':'Independent review of fresh N4 freeze baseline, not full TR-046 acceptance','platform':platform.platform()}
try:
    gate=read(ev/'audit/incremental-gate.json');assert gate['status']=='PASS'
    for item in gate['inputs']:assert hashlib.sha256(Path(item['path']).read_bytes()).hexdigest()==item['sha256'],item['path']
    host=read(ev/'host-build/host-build.json')['binary'];worker=read(root/'artifacts/v0.3/n4-20260929/build-normal/worker-build.json')['binary']
    record.update(host=host,worker=worker,architectures={})
    for arch in ('x64','x86'):
        folder=ev/(arch+'-resources');r=read(folder/'result.json')
        assert r['executionStatus']=='PASS' and r['targetExitCode']==0 and r['finalTargetExitCode']==0
        assert r['hostSha256']==host['sha256'] and r['workerSha256']==worker['sha256']
        assert r['kind']=='REAL_OS_ONE_WARMUP_TWENTY_MEASURED_WITH_OBSERVER_CONTROL'
        fixture=lines(folder/'fixture.jsonl');ready=fixture[0];assert ready['architecture']==arch
        calls=[f for f in fixture if f['kind']=='call'];beats=[f for f in fixture if f['kind']=='heartbeat']
        assert len(calls)==24 and [c['totalCalls'] for c in calls]==list(range(1,25))
        assert all(b['value']>a['value'] for a,b in zip(beats,beats[1:]))
        cycles=read(folder/'cycle21/cycles.json');control=read(folder/'observe21/cycles.json')
        for sequence in (cycles,control):
            assert sequence['status']=='PASS' and len(sequence['cycles'])==21
            for index,row in enumerate(sequence['cycles']):
                assert row['cycle']==index+1 and row['exitCode']==0
                assert row['phase']==('warmup' if index==0 else 'measured')
                assert row['measuredIndex']==(None if index==0 else index)
                assert row['directory']==('warmup' if index==0 else 'measured-'+str(index))
        workers=[]
        for index,row in enumerate(cycles['cycles']):
            s=session(folder/'cycle21'/row['directory'],ready,1,host['sha256'],worker['sha256'])
            assert s['events'][0]['tid']==calls[index+2]['tid']
            workers.append(s['resourceSamples']['workerPrivatePeakEstimate'])
        counts=[c['after']['handles'] for c in cycles['cycles']];memory=[c['after']['privateBytes'] for c in cycles['cycles']]
        cold=max(counts)-cycles['before']['handles'];steady=max(counts[1:])-counts[0]
        assert cold<=10 and steady<=2
        assert max(memory)-cycles['before']['privateBytes']<=16*1024**2 and max(memory[1:])-memory[0]<=16*1024**2
        samples=r['samples'];observer=max(s['hostPrivateBytes'] for s in samples if s['mode']=='observe21')
        host_peak=max(s['hostPrivateBytes'] for s in samples if s['mode']=='cycle21')
        target_peak=max(s['targetPrivateBytes'] for s in samples if s['mode']=='cycle21')
        increments={'host':max(0,host_peak-observer),'agent':max(0,target_peak-r['targetInitialPrivateBytes']),'worker':max(workers)}
        assert increments['host']<=128*1024**2 and increments['agent']<=96*1024**2 and increments['worker']<=384*1024**2
        record['architectures'][arch]={'resourceStatus':'PASS','fixtureSha256':r['fixtureSha256'],'coldHandleGrowth':cold,'steadyHandleGrowth':steady,
            'handles':trend(counts),'privateBytes':trend(memory),'peakBytes':increments,'coldPrivateGrowthMax':max(memory)-cycles['before']['privateBytes'],
            'steadyPrivateGrowthMax':max(memory[1:])-memory[0]}
    baseline=read(ev/'paired-baseline/baseline.json');assert baseline['executionStatus']=='PASS'
    for arch in ('x64','x86'):
        values=[]
        for index in range(1,6):
            folder=ev/'paired-baseline'/(arch+'-pair-'+str(index));r=read(folder/'result.json')
            assert r['executionStatus']=='PASS' and r['targetExitCode']==0 and r['finalTargetExitCode']==0
            assert r['hostSha256']==host['sha256'] and r['workerSha256']==worker['sha256']
            assert r['fixtureSha256']==record['architectures'][arch]['fixtureSha256']
            fixture=lines(folder/'fixture.jsonl');s=session(folder/'session',fixture[0],17,host['sha256'],worker['sha256'])
            timed=[f for f in fixture if f['kind']=='timed_calls'];assert len(timed)==2 and all(t['expectedCount']==16 for t in timed)
            assert timed[0]['qpcFrequency']==timed[1]['qpcFrequency']
            value=(int(timed[1]['qpcTicks'])-int(timed[0]['qpcTicks']))*1e6/int(timed[0]['qpcFrequency'])/16
            assert abs(value-r['addedUsPerEntry'])<1e-9
            assert all(e['tid']==timed[1]['tid'] for e in s['events'])
            values.append(value)
        assert statistics.median(values)<=100
        record['architectures'][arch]['addedUsPerEntry']={'pairs':values,'min':min(values),'median':statistics.median(values),'p95':max(values),'max':max(values)}
    pb=read(root/'artifacts/v0.3/n4-20260929/n4-result.json');assert len(pb['pb'])==8 and all(p['status']=='PASS' for p in pb['pb'])
    record['PB']='8/8 PASS; prior locked minimal functional evidence reused'
    record['status']='PASS'
except Exception as error:record['error']=str(error)
record['evidence']=[{'path':p,'sha256':s} for p,s in sorted(evidence.items())]
(ev/'independent-review.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps({k:v for k,v in record.items() if k!='evidence'},indent=2))
raise SystemExit(0 if record['status']=='PASS' else 1)
