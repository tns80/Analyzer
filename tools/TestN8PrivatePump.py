"""No-target OLD/NEW actual private-pipe proof. Never authorizes target attach."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('output',type=Path);p.add_argument('--worker',default='06');a=p.parse_args()
root=Path(__file__).resolve().parent.parent;out=a.output.resolve()
assert out.is_relative_to(root/'artifacts/v0.3/n8-20261001') and not out.exists()
out.mkdir(parents=True);build=root/'build/v0.3/n8-20261001'/out.name;build.mkdir(parents=True,exist_ok=False)
base=root/f'artifacts/v0.3/n8-20261001/worker-default-{a.worker}/worker-build.json'
record=json.loads(base.read_text(encoding='utf-8'));env=dict(os.environ)
env.update({k:v for k,v in record['environment'].items() if v is not None})
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def run(command,log,timeout=90):
    with log.open('wb') as f:return subprocess.run(command,cwd=build,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=timeout).returncode
m={'kind':'N8_NO_TARGET_SHARED_PUMP','status':'FAIL','REAL_OS':'NOT_RUN','completePreAttachGate':'NOT_RUN','N8':'NOT_COMPLETE','builds':[],'tests':[],
   'baseWorkerManifest':{'path':str(base),'sha256':sha(base)},'historicalPreparationRoot':'NOT_PROVED'}
inputs=[base,Path(__file__),root/'tests/trace_n8_pump_probe.cpp',root/'tests/trace_n8_pump_host.cpp']
try:
    changed={'trace_worker.cpp','trace_worker_bringup.h','trace_worker_schedule.h','trace_worker_group.h'}
    for r in record['inputs']:
        path=Path(r['path']);inputs.append(path)
        if path.name not in changed:assert sha(path)==r['sha256'],str(path)
    inputs += [root/'src/trace_worker_client.h',root/'src/trace_host_deadlines.h',root/'src/trace_wire.h']
    old=subprocess.check_output(['git','show','622d342:src/trace_worker.cpp'],cwd=root)
    old_manifest=root/'artifacts/v0.3/n8-20261001/worker-default-05/worker-build.json';inputs.append(old_manifest)
    previous=json.loads(old_manifest.read_text(encoding='utf-8'))
    assert hashlib.sha256(old).hexdigest()==next(r['sha256'] for r in previous['inputs'] if Path(r['path']).name=='trace_worker.cpp')
    # Raw terminal adaptation only; ACK gate, one-frame scheduling, caps,
    # deadlines, framing and Job checks are byte-for-byte original.
    anchor=b'if (pendingOpcode == "sessionStopped")terminalExit=failed?4:notice.second.at("cleanupStatus") == "complete" ? 0 : 3;'
    assert old.count(anchor)==1
    adapted=old.replace(anchor,anchor+b'\n            if(pendingOpcode=="unitNativeClosed")terminalExit=0;')
    snapshot=build/'trace_worker_old.h';snapshot.write_bytes(adapted);inputs.append(snapshot)
    m['oldScheduling']={'checkpoint':'622d342','originalSHA256':hashlib.sha256(old).hexdigest(),'adaptedSHA256':sha(snapshot),
        'onlyAdaptation':'TEST_ONLY raw terminal opcode after actual native close/deinit; no normalized notice'}
    for name,define in [('old','N8_PROOF_OLD'),('new',None),('record-cap','N8_PROOF_RECORD_CAP'),('byte-cap','N8_PROOF_BYTE_CAP')]:
        d=build/name;d.mkdir();binary=d/'probe.exe'
        cmd=[str(root/'tests/trace_n8_pump_probe.cpp') if Path(x).name=='trace_worker.cpp' else x for x in record['command']]
        cmd=[('/Fe:'+str(binary)) if x.startswith('/Fe:') else ('/Fo:'+str(d/'probe.obj')) if x.startswith('/Fo:') else ('/MAP:'+str(d/'probe.map')) if x.startswith('/MAP:') else x for x in cmd]
        cmd[1:1]=['/I'+str(root/'src'),'/I'+str(build),'/DANALYZER_N7_INTERNAL_PROGRESS','/DANALYZER_N8_RAW_PIPE_PROOF']
        if define:cmd.insert(1,'/D'+define)
        code=run(cmd,out/(name+'-build.log'));b={'variant':name,'command':cmd,'exitCode':code};m['builds'].append(b);assert code==0,name+' compile'
        b['binary']={'path':str(binary),'sha256':sha(binary)}
    host=build/'host.exe';lib=root/'build/v0.3-n5-20260930/analyzer/Release/analyzer_test_core.lib';inputs.append(lib)
    cmd=[record['command'][0],'/nologo','/std:c++20','/O2','/MD','/EHsc','/utf-8','/W4','/DNOMINMAX','/DWIN32_LEAN_AND_MEAN','/DUNICODE','/D_UNICODE',
        '/I'+str(root/'src'),'/I'+str(root/'third_party'),str(root/'tests/trace_n8_pump_host.cpp'),'/Fe:'+str(host),'/Fo:'+str(build/'host.obj'),'/link',str(lib),'bcrypt.lib','version.lib','psapi.lib','/DYNAMICBASE','/NXCOMPAT']
    code=run(cmd,out/'host-build.log');m['builds'].append({'variant':'host','command':cmd,'exitCode':code});assert code==0,'host compile'
    m['builds'][-1]['binary']={'path':str(host),'sha256':sha(host)}
    cases=[('old-identical-latency','old','latency'),('new-identical-latency','new','latency'),('new-latency-repeat','new','latency'),('new-fast','new','fast'),
        ('new-expired','new','expired'),('record-cap','record-cap','caps'),('byte-cap','byte-cap','caps'),
        ('gap-ack','new','gap-ack'),('backward-ack','new','backward-ack'),('duplicate-ack','new','duplicate-ack')]
    for name,variant,mode in cases:
        d=out/name;d.mkdir();code=run([str(host),str(build/variant/'probe.exe'),str(d),mode],d/'driver.log',20)
        t={'name':name,'driverExitCode':code};m['tests'].append(t);assert code==0,name+' driver'
        r=json.loads((d/'result.json').read_text(encoding='utf-8'));q=r['probe'];t.update(cleanup=r['completeCleanupProof'],elapsedMs=r['elapsedMs'],frames=r['received'],acks=q['acked'])
        wire=[json.loads(s) for s in (d/'wire.jsonl').read_text(encoding='utf-8').splitlines()]
        emitted=[x['frame'] for x in wire if x['direction']=='worker-host'];sent=[x['frame'] for x in wire if x['direction']=='host-worker']
        assert [x['batchSequence'] for x in emitted]==list(range(1,len(emitted)+1))
        assert [x['batchSequence'] for x in sent]==list(range(1,len(sent)+1))
        if name.startswith('new-') and name!='new-expired':
            acknowledgments=[x for x in sent if x['opcode']=='ack']
            assert [x['body']['sequence'] for x in acknowledgments]==[x['batchSequence'] for x in emitted]
            assert all(len(x['body'])==1 for x in acknowledgments),'batched/synthetic ACK'
        assert r['jobVerified'] and q['targetAttach']=='NOT_RUN' and not q['sinkTruncated'] and not q['sinkFailed']
        assert any(x['stage']=='deinit_done' for x in q['timeline']),name+' deinit'
        if name=='old-identical-latency':assert r['completeCleanupProof']=='FAIL' and q['started']<6 and r['transportError'].startswith('CLEANUP_UNCONFIRMED')
        elif name in ('new-identical-latency','new-latency-repeat','new-fast'):
            assert r['completeCleanupProof']=='PASS' and q['maxFrames']<=2 and q['maxRecords']<=256 and q['maxBytes']<=512*1024
            assert q['emitted']==q['acked']==120 and sum(x['stage']=='native_join' for x in q['timeline'])==6
            assert max(x['ms'] for x in q['timeline'] if x['stage'] in ('shared_close_done','deinit_done','terminal_raw_ack'))<3000
        elif name=='new-expired':assert r['completeCleanupProof']=='FAIL' and r['transportError'].startswith('CLEANUP_UNCONFIRMED')
        elif name=='record-cap':assert q['emitted']==256 and q['error']=='TRACE_BUDGET_EXCEEDED' and q['exitCode']==5
        elif name=='byte-cap':assert q['emitted']==0 and q['error']=='TRACE_BUDGET_EXCEEDED' and q['exitCode']==5
        else:assert q['error']=='PROTOCOL_ERROR' and q['exitCode']==6
        t['assertions']='PASS'
    m['status']='PASS';m['cleanupCandidateProof']='PASS';m['historicalPreparationRoot']='NOT_PROVED'
finally:
    m['inputs']=[{'path':str(p),'sha256':sha(p)} for p in dict.fromkeys(inputs)]
    (out/'manifest.json').write_text(json.dumps(m,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'status':m['status'],'tests':len(m['tests']),'targetAttach':'NOT_RUN'}))
