"""Approved B: actual owned-DLL lifecycle; no synthetic backend notifications."""
import argparse
from collections import Counter
import json
from pathlib import Path
import queue
import subprocess
import threading
from trace_timezone_oracle import Fixture
from trace_timezone_matrix import gate,sha,require

def run(build,evidence,out,arch,mode):
    out.mkdir(parents=True,exist_ok=False)
    gate_hash=gate(evidence)
    binary=build/f'timezone-{arch}/Release/trace_lifecycle_fixture.exe'
    worker=build/'probe-worker/analyzer-trace-worker.exe';host=build/'host-03/trace-bringup-host.exe'
    result={'kind':'REAL_OS','basis':'V03-S1.2 + N5-AMEND-A/B-20260930','case':'B-'+mode,'architecture':arch,
            'status':'FAIL','fixtureHash':sha(binary),'workerHash':sha(worker),'hostHash':sha(host),'gateHash':gate_hash,
            'probeHash':sha(binary.parent/'analyzer-n5-lifecycle-probe.dll'),'oracleCalls':[],'loaderOracle':[]}
    fixture=None;driver=None;records=[]
    try:
        fixture=Fixture(binary.resolve(),(out/'oracle.jsonl').resolve());ready=fixture.next();result['ready']=ready
        require(ready['kind']=='ready' and ready['pointerWidth']==(8 if arch=='x64' else 4),'independent fixture ready/architecture')
        require(not ready['initialProbeState']['namedPresent'] and not ready['initialProbeState']['listed'],'initial probe absent')
        rows=queue.Queue()
        with (out/'host-stderr.log').open('w',encoding='utf-8') as errors:
            driver=subprocess.Popen([str(host.resolve()),str(ready['pid']),str(binary.resolve()),str(worker.resolve()),str((out/'session').resolve()),'--probe-'+mode],
                stdout=subprocess.PIPE,stderr=errors,text=True,encoding='utf-8',creationflags=subprocess.CREATE_NO_WINDOW)
            def reader():
                for line in driver.stdout:rows.put(json.loads(line))
                rows.put({'kind':'EOF'})
            threading.Thread(target=reader,daemon=True).start()
            def until(kind,**fields):
                while True:
                    row=rows.get(timeout=12);records.append(row)
                    require(row['kind']!='EOF','host ended before lifecycle milestone')
                    if row['kind']==kind and all(row.get(k)==v for k,v in fields.items()):return row
            until('recording')
            fixture.command('state');state=fixture.next();result['afterReadyState']=state
            require(not any(state[k] for k in ['namedPresent','listed','oldImageMapped']),'actual profile-ready probe absent')
            count=7 if mode=='seven' else 5 if mode=='threads' else 1;threads=4 if mode=='threads' else 1
            generations=[1] if mode=='smoke' else [1,2]
            for generation in generations:
                fixture.command('load');loaded=fixture.next();require(loaded['kind']=='loaded','actual LoadLibrary')
                result['loaderOracle'].append(loaded)
                if mode=='ack-delay':
                    until('binding_pending',generation=generation)
                    fixture.command('call 1 1 a');pending=fixture.next();require(pending['return']==0x4e354142 and fixture.next()['kind']=='complete','Real pre-ACK call survives')
                    result.setdefault('preAckCalls',[]).append(dict(pending,generation=generation))
                active=until('binding_active',generation=generation,apiCandidates=['AnalyzerN5LifecycleProbe'])
                result.setdefault('active',[]).append(active)
                fixture.command(f'call {count} {threads} {"both" if count>1 else "a"}')
                calls=[]
                while True:
                    call=fixture.next()
                    if call['kind']=='complete':break
                    require(call['kind']=='call' and call['return']==0x4e354142 and call['lastError']==0x5a123456,'independent return/error oracle')
                    calls.append(dict(call,generation=generation))
                require(len(calls)==count*threads==call['actualCalls'],'predefined actual call count')
                require(len(Counter(c['tid'] for c in calls))==threads,'independent threads')
                result['oracleCalls']+=calls
                if generation==1 and mode!='smoke':
                    fixture.command('unload');unloaded=fixture.next();result['loaderOracle'].append(unloaded)
                    require(unloaded['kind']=='unloaded' and unloaded['freeLibrarySucceeded'],'own reference released')
                    require(not any(unloaded['moduleState'][k] for k in ['namedPresent','addressPresent','listed','oldImageMapped']),'independent loader/list/mapping real unmap')
                    until('binding_closed',generation=1,bindingId=active['bindingId'])
                    fixture.command('state');gap=fixture.next();result['gapState']=gap
                    require(not any(gap[k] for k in ['namedPresent','addressPresent','listed','oldImageMapped']),'real unloaded gap')
            until('detached',status='PASS');require(driver.wait(timeout=5)==0,'host successful exit')
        session=json.loads((out/'session/result.json').read_text(encoding='utf-8'));result['sessionPath']=str((out/'session/result.json').resolve())
        require(session['status']=='PASS' and session['agentVariant']=='N5_TEST_ONLY_LIFECYCLE','test-only build identity')
        require(session['cleanup']['cleanupStatus']=='complete' and session['workerExitCode']==0 and session['targetAliveAfterDetach'],'cleanup and survival')
        require(session['sameLeaseBeforeAttach'] and session['sameLeaseAfterDetach'],'same Observer identity lease')
        require(session['identity']['pid']==ready['pid'] and session['identity']['creationTimeTicks']==ready['creationTimeTicks'],'independent identity linkage')
        bindings=[b for b in session['bindings'] if b['api']=='AnalyzerN5LifecycleProbe']
        bindings.sort(key=lambda b:b['generation']);require([b['generation'] for b in bindings]==[0]+generations,'placeholder/new generations')
        require(len(set(b['bindingId'] for b in bindings))==len(bindings),'new immutable binding IDs')
        require(bindings[0]['status']=='unavailable' and bindings[0]['resolution']=='unresolved' and not bindings[0]['windows'],'real missing no window')
        require(all(b['phase']=='dynamic' and b['terminal'] and len(b['windows'])==1 and b['windows'][0]['activeUntil'] for b in bindings[1:]),'dynamic registration and closed terminal windows')
        direct=[e for e in session['events'] if e['api']=='AnalyzerN5LifecycleProbe']
        byid={b['bindingId']:b for b in bindings}
        require(Counter((byid[e['bindingId']]['generation'],e['tid']) for e in direct)==Counter((c['generation'],c['tid']) for c in result['oracleCalls']),'real generation/TID/count partition')
        require(all(e['apiCandidates']==['AnalyzerN5LifecycleProbe'] and e['timezoneContext']=='unknown' and e['callerModule']=='trace_lifecycle_fixture.exe' for e in direct),'independent probe/caller/context')
        require(sum(a['count'] for a in session['aggregates'])==len(session['events']) and not session['loss']['droppedKnown'] and not session['loss']['lossUnknown'],'raw/aggregate and no loss')
        if count>1:
            require(all(len({e['callerAddress'] for e in direct if e['tid']==tid})==2 for tid in {e['tid'] for e in direct}),'same thread different caller grouping')
        fixture.command('h');require(fixture.next()['kind']=='heartbeat','post-detach heartbeat')
        fixture.command('call 1 1 a');require(fixture.next()['return']==0x4e354142 and fixture.next()['kind']=='complete','post-detach function survival')
        fixture.command('q');require(fixture.next()=={'kind':'natural_exit','exitCode':0} and fixture.process.wait(timeout=5)==0,'natural exit')
        result.update(status='PASS',directEvents=len(direct),generations=[b['generation'] for b in bindings],bindingIds=[b['bindingId'] for b in bindings],
            sameAddressReload=len(bindings)>2 and bindings[1]['address']==bindings[2]['address'],legacySystemUcrtLifecycle='BLOCKED_NOT_PROVEN')
    except Exception as error:result['error']=repr(error)
    finally:
        if driver is not None and driver.poll() is None:
            try:driver.wait(timeout=8)
            except subprocess.TimeoutExpired:result['hostUnconfirmed']=True
        if fixture is not None:
            try:result['targetExitCode']=fixture.finish()
            except Exception as error:result['targetCleanupError']=repr(error)
        (out/'host-stdout.json').write_text(json.dumps(records,indent=2)+'\n',encoding='utf-8')
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    require(result['status']=='PASS',result);return result

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('build',type=Path);p.add_argument('evidence',type=Path);p.add_argument('output',type=Path)
    p.add_argument('--arch',choices=['x64','x86'],required=True);p.add_argument('--mode',choices=['smoke','lifecycle','seven','threads','ack-delay'],default='lifecycle')
    a=p.parse_args();r=run(a.build.resolve(),a.evidence.resolve(),a.output.resolve(),a.arch,a.mode);print(json.dumps({k:r[k] for k in ['status','architecture','case','directEvents','generations','sameAddressReload']}))
