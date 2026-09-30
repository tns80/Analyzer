"""N5 REAL_OS owned-fixture acceptance with independent call/output oracle.

No target kill, privilege retry, arbitrary scripts/addresses or Analyzer-derived expectations.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
from trace_timezone_oracle import Fixture,WIN32,UCRT,POINTER

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def require(value,why):
    if not value:raise AssertionError(why)
def gate(evidence):
    value=json.loads((evidence/'pre-attach-gate.json').read_text(encoding='utf-8'))
    require(value['status']=='PASS','Pre-attach gate BLOCKED')
    for item in value['inputs']:require(sha(Path(item['path']))==item['sha256'],f'Pre-attach drift: {item["path"]}')
    return sha(evidence/'pre-attach-gate.json')

def run_case(build,evidence,out,arch,api,count=1,threads=1,context='null',smoke=False,lifecycle=False,zero=False,amended=False):
    out.mkdir(parents=True,exist_ok=False)
    binary=(build/f'timezone-{arch}/Release/trace_timezone_fixture.exe').resolve()
    host=(build/f'{"host-03" if amended else "host"}/trace-bringup-host.exe').resolve();worker=(build/f'{"smoke" if smoke else "worker"}/analyzer-trace-worker.exe').resolve()
    result={'kind':'REAL_OS_INDEPENDENT_OWNED_FIXTURE','status':'FAIL','architecture':arch,'api':api,'count':count,'threads':threads,
            'context':context,'smokeSubset':smoke,'lifecycle':lifecycle,'zero':zero,'fixtureSha256':sha(binary),'workerSha256':sha(worker),
            'hostSha256':sha(host),'calls':[]}
    fixture=None;driver=None;hostLines=[]
    if amended:result['basis']='V03-S1.2 + N5-AMEND-A/B-20260930';result['scope']='A';result['legacySystemUcrtLifecycle']='BLOCKED_NOT_PROVEN'
    try:
        fixture=Fixture(binary,(out/'oracle.jsonl').resolve());ready=fixture.next();require(ready['kind']=='ready','fixture ready')
        require(not ready['ucrtInitiallyLoaded'],'Independent fixture is initially UCRT unloaded')
        require(ready['pointerWidth']==(8 if arch=='x64' else 4),'fixture pointer width')
        result['ready']=ready
        if api in UCRT and not lifecycle and not zero:
            fixture.command('load');require(fixture.next()['kind']=='loaded','preload fixture UCRT')
        def oracle_calls(n,ts):
            fixture.command(f'call {api} {n} {ts} {context}');values=[]
            while True:
                value=fixture.next()
                if value['kind']=='complete':break
                require(value['kind']=='call' and value['api']==api,'Independent actual API oracle');values.append(value)
            require(len(values)==n*ts==value['actualCalls'],'Independent actual call count')
            return values
        def semantics(value):
            if api=='GetLocalTime':require(value['clockBoundsValid'],'Real clock independent time bounds')
            return {k:value[k] for k in ['return','returnNonNull','output','lastError','errno'] if k in value and not(k=='output' and api=='GetLocalTime')}
        if amended and not zero:
            require(not lifecycle,'Amended A never substitutes system UCRT lifecycle')
            result['beforeAttachControl']=oracle_calls(count,threads)
            expectedSemantics=Counter(json.dumps(semantics(r),sort_keys=True) for r in result['beforeAttachControl'])
        lines=queue.Queue()
        def read():
            for line in driver.stdout:lines.put(json.loads(line))
            lines.put({'kind':'EOF'})
        selected=0 if zero else count*threads*(2 if lifecycle else 1)
        mode=f'--timezone:{api}:{selected}:{"late" if lifecycle else "full"}'
        with (out/'host-stderr.log').open('w',encoding='utf-8') as errors:
            driver=subprocess.Popen([str(host),str(ready['pid']),str(binary),str(worker),str(out/'session'),mode],
                                    stdout=subprocess.PIPE,stderr=errors,text=True,encoding='utf-8',creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=read,daemon=True).start()
            def next_host():
                row=lines.get(timeout=15);hostLines.append(row)
                require(row['kind']!='EOF','host ended before acceptance milestone');return row
            def until(kind,**fields):
                while True:
                    row=next_host()
                    if row['kind']==kind and all(row.get(k)==v for k,v in fields.items()):return row
            until('recording')
            def activated(generation):
                seen=set()
                while len(seen)<10:
                    row=next_host()
                    if row['kind']=='binding_active' and row['generation']==generation:
                        seen.update(set(row['apiCandidates'])&set(UCRT))
            def calls():
                fixture.command(f'call {api} {count} {threads} {context}')
                rows=[]
                while True:
                    row=fixture.next()
                    if row['kind']=='complete':break
                    require(row['kind']=='call' and row['api']==api,'independent oracle call');rows.append(row)
                require(len(rows)==count*threads==row['actualCalls'],'Independent actual call count')
                tids=Counter(r['tid'] for r in rows);require(len(tids)==threads and all(n==count for n in tids.values()),'independent thread oracle')
                result['calls'].extend(rows)
            if zero:
                fixture.command('static');static=fixture.next();require(static['kind']=='static_oracle' and (amended or static['ucrtStillMissing']) and static['localtimeNonNull'] and static['gmtimeNonNull'] and static['timePositive'],'static/UTC surface limitation oracle')
                result['staticOracle']=static
            elif lifecycle:
                fixture.command('load');require(fixture.next()['kind']=='loaded','real late load');activated(1);calls()
                fixture.command('unload');unloaded=fixture.next();require(unloaded['kind']=='unloaded' and not unloaded['ucrtStillLoaded'],'real unload')
                result['unloaded']=unloaded
                fixture.command('load');require(fixture.next()['kind']=='loaded','real reload');activated(2);calls()
            elif not zero:calls()
            until('detached',status='PASS');require(driver.wait(timeout=5)==0,'host successful cleanup')
        session=json.loads((out/'session/result.json').read_text(encoding='utf-8'));result['sessionPath']=str((out/'session/result.json').resolve())
        require(session['status']=='PASS' and session['cleanup']['cleanupStatus']=='complete' and session['workerExitCode']==0,'trace cleanup')
        require(session['sameLeaseBeforeAttach'] and session['sameLeaseAfterDetach'] and session['targetAliveAfterDetach'],'Observer identity/survival')
        identity=session['identity'];require(identity['pid']==ready['pid'] and identity['creationTimeTicks']==ready['creationTimeTicks'],'Independent PID/ticks')
        require(identity['runtimeArchitecture']==arch,'actual runtime architecture')
        events=session['events'];require(len({e['eventId'] for e in events})==len(events),'raw unique event IDs')
        require(all(e['processEvidenceId']==identity['processEvidenceId'] and e['pid']==identity['pid'] and e['architecture']==arch for e in events),'event identity linkage')
        require(not session['loss']['droppedKnown'] and not session['loss']['lossUnknown'],'No known/unknown loss')
        direct=[e for e in events if e['callerModule']=='trace_timezone_fixture.exe' and api in e['apiCandidates']]
        require(len(direct)==selected,'direct fixture entry count, independent of nested APIs')
        expected=Counter(c['tid'] for c in result['calls']);require(Counter(e['tid'] for e in direct)==expected,'Independent TID/count oracle')
        expected_context='unknown' if api in UCRT else 'explicit_argument' if api in POINTER and context=='explicit' else 'system_default_requested'
        require(all(e['timezoneContext']==('unknown' if e['api'] is None else expected_context) for e in direct),'context classification')
        all_ids={e['eventId'] for e in events}
        require(sum(a['count'] for a in session['aggregates'])==len(events),'raw/aggregate retained count')
        require(set(i for a in session['aggregates'] for i in a['eventIds'])==all_ids,'aggregate raw reference closure')
        bindings={b['bindingId']:b for b in session['bindings']}
        for e in events:
            b=bindings[e['bindingId']];require(e['api']==b['api'] and e['apiCandidates']==b['apiCandidates'],'binding/event identity')
            require(len(b['windows'])==1 and b['windows'][0]['activeUntil'] is not None,'real closed coverage')
        if (zero and not amended) or lifecycle:
            missing=[b for b in bindings.values() if b['apiModule']=='ucrtbase.dll' and b['generation']==0]
            require(len(missing)==10 and all(b['resolution']=='unresolved' and b['reason']=='module_not_loaded' and b['status']=='unavailable' and not b['windows'] for b in missing),'Missing UCRT no fake window')
        if lifecycle:
            require(session['sessionStatus']=='partial','late load gap reported honestly')
            for name in UCRT:
                versions=sorted((b for b in bindings.values() if name in b['apiCandidates']),key=lambda b:b['generation'])
                require([b['generation'] for b in versions]==[0,1,2] and len({b['bindingId'] for b in versions})==3,'new generations and binding IDs')
                require(all(b['phase']=='dynamic' and b['terminal'] and len(b['windows'])==1 for b in versions[1:]),'unload/reload new registration/window and terminal')
            require(Counter(bindings[e['bindingId']]['generation'] for e in direct)==Counter({1:count*threads,2:count*threads}),'real old/new generation call partition')
        elif not smoke:
            require({api for b in session['registrations'] for api in b['apiCandidates']}==set(WIN32+UCRT),'fixed 19 real profile registrations, allowing address aliases')
        if amended:
            require(session['agentVariant']=='TZ_CORE_1','Default product build exclusively')
            actual_ucrt=session['bootstrapFacts']['afterIdentity']['ucrt']
            initial=[b for b in bindings.values() if b['apiModule']=='ucrtbase.dll' and b['generation']==0]
            require(len(initial)==10 and all((b['resolution']!='unresolved')==actual_ucrt for b in initial),'Actual profile-ready UCRT state, never fake missing')
            result['actualReadyUcrtPresent']=actual_ucrt
            if not zero:
                require(Counter(json.dumps(semantics(r),sort_keys=True) for r in result['calls'])==expectedSemantics,'Hooked business output/return/LastError/errno versus independent control')
                result['afterDetachControl']=oracle_calls(count,threads)
                require(Counter(json.dumps(semantics(r),sort_keys=True) for r in result['afterDetachControl'])==expectedSemantics,'Post-cleanup business semantics versus independent control')
                result['businessSemantics']='PASS'
        fixture.command('h');require(fixture.next()['kind']=='heartbeat','target heartbeat after detach')
        # Exercise the selected business call again after cleanup, outside trace.
        if not zero:
            fixture.command(f'call {api} 1 1 {context}')
            require(fixture.next()['kind']=='call' and fixture.next()['kind']=='complete','post-detach target API survives')
        fixture.command('q');require(fixture.next()=={'kind':'natural_exit','exitCode':0},'natural exit oracle')
        require(fixture.process.wait(timeout=5)==0,'target natural exit code')
        result.update(status='PASS',rawEvents=len(events),directEvents=len(direct),aggregateCount=len(session['aggregates']),sessionStatus=session['sessionStatus'],cleanup='PASS',targetSurvivalNaturalExit='PASS')
    except Exception as error:
        result['error']=repr(error)
    finally:
        if driver is not None and driver.poll() is None:
            driver.kill();driver.wait(timeout=5);result['ownedHostWatchdog']=True # Owned host Job only; never the target.
            time.sleep(2.1) # Agent lease expiration permits cleanup before fixture's own exit.
        if fixture is not None:
            try:result['targetExitCode']=fixture.finish()
            except Exception as error:result['targetCleanupError']=repr(error)
        (out/'host-stdout.json').write_text(json.dumps(hostLines,indent=2)+'\n',encoding='utf-8')
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    require(result['status']=='PASS',result);return result

def main():
    p=argparse.ArgumentParser();p.add_argument('build',type=Path);p.add_argument('evidence',type=Path);p.add_argument('output',type=Path)
    p.add_argument('--arch',choices=('x64','x86'),default='x64');p.add_argument('--api',choices=WIN32+UCRT,default='GetLocalTime')
    p.add_argument('--count',type=int,choices=(1,5,7),default=1);p.add_argument('--threads',type=int,choices=(1,4),default=1)
    p.add_argument('--context',choices=('null','explicit'),default='null');p.add_argument('--smoke',action='store_true');p.add_argument('--lifecycle',action='store_true');p.add_argument('--zero',action='store_true')
    p.add_argument('--amended',action='store_true',help='Approved A basis; retains original legacy lifecycle behavior without this flag')
    a=p.parse_args();gate_hash=gate(a.evidence.resolve())
    value=run_case(a.build.resolve(),a.evidence.resolve(),a.output.resolve(),a.arch,a.api,a.count,a.threads,a.context,a.smoke,a.lifecycle,a.zero,a.amended)
    print(json.dumps({'status':value['status'],'architecture':a.arch,'api':a.api,'raw':value['rawEvents'],'direct':value['directEvents'],'gateSha256':gate_hash}))

if __name__=='__main__':main()
