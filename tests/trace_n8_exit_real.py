"""N8 TR-031 fixed owned-tree natural exits; same existing TEST_ONLY controller."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import time
import traceback
from trace_tree_oracle import Tree
from trace_n8_oracle_io import ReaderCapture, held_process_fact
from trace_teardown_evidence import error_fact, persist_final_result
from trace_timezone_matrix import gate, sha
from trace_n8_stop_handshake import RootStopHandshake, validate_terminal

def main():
    p=argparse.ArgumentParser()
    for name in ('controller','build','evidence','output'): p.add_argument(name,type=Path)
    p.add_argument('--arch',choices=('x64','x86'),required=True)
    p.add_argument('--case',choices=('root-before-prepare','root-recording-exit','child-before-prepare','child-prepared-exit','child-recording-exit'),required=True)
    a=p.parse_args(); g=json.loads((a.evidence/'pre-attach-gate.json').read_text()); assert g['completeness']=='COMPLETE'
    gate_hash=gate(a.evidence.resolve())
    fixture=(a.build/f'tree-{a.arch}/Release/trace_tree_fixture.exe').resolve()
    worker=(a.build/'worker/analyzer-trace-worker.exe').resolve()
    for path in (a.controller.resolve(),fixture,Path(__file__).resolve()):
        assert any(Path(i['path'])==path and i['sha256']==sha(path) for i in g['inputs'])
    out=a.output.resolve(); out.mkdir(parents=True,exist_ok=False)
    result={'kind':'N8_TR031_REAL_OS_INDEPENDENT_OWNED_ORACLE','status':'FAIL','case':a.case,'architecture':a.arch,
            'gateSHA256':gate_hash,'controllerSHA256':sha(a.controller),'workerSHA256':sha(worker),'fixtureSHA256':sha(fixture),
            'controllerCase':'cancel-recording; no cancel command sent','commands':[]}
    tree=driver=capture=None; milestones=[]; counts=Counter()
    root_stop = RootStopHandshake() if a.case=='root-before-prepare' else None
    try:
        tree=Tree(fixture,out/'oracle')
        before={pid:tree.command(pid,'g 1') for pid in tree.nodes}
        beat={pid:tree.command(pid,'h') for pid in tree.nodes}
        expected=tree.descendants(); root=tree.root['pid']
        victim=root if a.case.startswith('root') else next(pid for pid in expected if not any(n['parentPid']==pid for n in tree.nodes.values()))
        result.update(independentExpectedIdentities=[tree.nodes[pid] for pid in sorted(expected)],victim=tree.nodes[victim],before=before)
        driver=subprocess.Popen([str(a.controller.resolve()),str(root),'existing-tree',str(worker),str(out/'session'),'cancel-recording'],
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8',
                                creationflags=subprocess.CREATE_NO_WINDOW)
        capture=ReaderCapture(driver,out)
        def until(kinds,predicate=lambda row:True):
            if isinstance(kinds,str): kinds=(kinds,)
            while True:
                row=capture.messages.get(timeout=15); milestones.append(row)
                if root_stop is not None: root_stop.observe(row)
                assert row['kind'] not in ('EOF','READER_FAILURE'), str(row)
                if row['kind'] in kinds and predicate(row): return row
        def command(text):
            if root_stop is not None: root_stop.command(text)
            row={'command':text,'sent':False,'atNs':time.monotonic_ns()}; result['commands'].append(row)
            driver.stdin.write(text+'\n'); driver.stdin.flush(); row['sent']=True
        def exit_victim():
            result['naturalExitCommandReply']=tree.command(victim,'q')
            result['victimHeldExit']=tree.wait_exit(victim)
        def call(pid):
            row=tree.command(pid,'g 1'); assert row['actualCalls']==1 and row['lastError']==0x5a123456 and row['year']>=2020
            result.setdefault('duringCalls',[]).append(row); counts[pid]+=row['actualCalls']
        until('frozen')
        observer=json.loads((out/'session/observer.json').read_text())
        facts={r['pid']:r for r in observer['runtimeObservation']['processes']}
        assert set(facts)==expected
        for pid in expected:
            assert facts[pid]['path']==tree.nodes[pid]['path'] and facts[pid]['creationTimeTicks']==tree.nodes[pid]['creationTimeTicks']
        if a.case in ('root-before-prepare','child-before-prepare'): exit_victim()
        command('prepare'); stage=until(('prepared','detached','terminal'))
        if a.case=='root-before-prepare':
            if stage['kind']=='prepared': stage=until(('detached','terminal'))
            assert root_stop.terminal is not None, 'missing root-stop terminal progression'
        else:
            assert stage['kind']=='prepared'
            if a.case=='child-prepared-exit': exit_victim()
            command('record'); until('recording')
            for pid in sorted(expected):
                if a.case not in ('child-before-prepare','child-prepared-exit') or pid!=victim: call(pid)
            if a.case in ('root-recording-exit','child-recording-exit'):
                until('event',lambda row:row['pid']==victim and row['api']=='GetLocalTime')
                exit_victim()
            if a.case=='child-recording-exit':
                call(root)
                until('event',lambda row:row['pid']==root and row['api']=='GetLocalTime')
            assert until(('detached','terminal'))['kind']=='detached'
        controller_exit=driver.wait(timeout=5)
        snapshot=json.loads((out/'session/result.json').read_text()); result['snapshotPath']=str(out/'session/result.json')
        if root_stop is not None:
            result['terminalValidation']=validate_terminal(snapshot,root,controller_exit)
        else:
            assert controller_exit==0 and snapshot['snapshotIsFinal'] and snapshot['cleanup']['cleanupStatus']=='complete' and snapshot['workerExitCode']==0
        targets=snapshot['targets']; excluded=snapshot['excluded']; partitions=targets+excluded
        assert len(partitions)==len(expected) and {r['pid'] for r in partitions}==expected
        assert not {r['pid'] for r in targets}&{r['pid'] for r in excluded}
        assert all(r.get('status')!='selected' for r in partitions)
        causes={r['code'] for r in snapshot['diagnostics']}|{code for r in targets for code in r['reasonCodes']}|{r['reasonCode'] for r in excluded}
        assert 'PROCESS_EXITED' in causes or (a.case=='child-before-prepare' and 'CHILD_DISAPPEARED' in causes)
        if a.case=='root-before-prepare':
            assert snapshot['traceStatus']=='failed' and not snapshot['events']
            assert not any(b['windows'] for b in snapshot['bindings'])
        else:
            assert snapshot['traceStatus']=='partial'
            if a.case=='child-before-prepare':
                stopped=next(t for t in excluded if t['pid']==victim)
                assert stopped['reasonCode']=='CHILD_DISAPPEARED'
            else:
                stopped=next(t for t in targets if t['pid']==victim)
                assert stopped['status']==('failed' if a.case=='child-prepared-exit' else 'partial') and 'PROCESS_EXITED' in stopped['reasonCodes']
            events=snapshot['events']; ids={e['eventId'] for e in events}
            assert len(ids)==len(events) and sum(r['count'] for r in snapshot['aggregates'])==len(events)
            assert {i for r in snapshot['aggregates'] for i in r['eventIds']}==ids
            direct=[e for e in events if 'GetLocalTime' in e['apiCandidates']]
            assert Counter(e['pid'] for e in direct)==counts
            bindings={b['bindingId']:b for b in snapshot['bindings']}
            for e in events:
                b=bindings[e['bindingId']]; f=facts[e['pid']]
                assert e['processId']==b['processId']==f['id'] and e['processEvidenceId']==b['processEvidenceId']==f['evidenceId']
                assert e['creationTimeTicks']==tree.nodes[e['pid']]['creationTimeTicks']
            result['independentCallsDuringWindow']=dict(counts); result['retainedEvents']=len(events)
        wire=[json.loads(line) for line in (out/'session/wire.jsonl').read_text().splitlines()]
        attempts=[r['frame']['body']['processId'] for r in wire if r['direction']=='worker-host' and r['frame']['opcode']=='attachAttemptStarted']
        assert len(attempts)==len(set(attempts)), 'no reattach'
        result.update(actualAttemptLedger=attempts,cleanup=snapshot['cleanup'],traceStatus=snapshot['traceStatus'])
        for pid in tree.nodes:
            if pid==victim: continue
            after=tree.command(pid,'g 1'); afterbeat=tree.command(pid,'h')
            assert after['actualCalls']==1 and after['lastError']==before[pid]['lastError']==0x5a123456 and after['year']>=2020
            assert afterbeat['value']>beat[pid]['value']
            result.setdefault('survivorBusiness',[]).append({'pid':pid,'call':after,'heartbeat':afterbeat})
        result['primary']={'status':'PASS'}; result['status']='PASS'
    except Exception as error:
        result['primary']={'status':'FAIL','error':error_fact(error)}; result['error']=repr(error)
        result['primaryTraceback']=traceback.format_exc()
    finally:
        if root_stop is not None: result['rootStopHandshake']=root_stop.report()
        if driver is not None:
            try:
                if driver.poll() is None: driver.stdin.close(); driver.wait(timeout=15)
            except Exception as error: result.update(status='FAIL',controllerTeardownError=error_fact(error))
            result['controllerOSExit']=held_process_fact(driver)
        if capture is not None:
            result['readers']=capture.finish()
            if result['readers']['status']!='PASS': result['status']='FAIL'
        (out/'milestones.json').write_text(json.dumps(milestones,indent=2)+'\n',encoding='utf-8')
        persist_final_result(result,tree.finish if tree is not None else lambda:{'status':'FAIL','error':'no owned fixture'},out/'result.json')
    print(json.dumps({'status':result['status'],'case':a.case,'architecture':a.arch,'error':result.get('error')}))
    return 0 if result['status']=='PASS' else 1

if __name__=='__main__': raise SystemExit(main())

