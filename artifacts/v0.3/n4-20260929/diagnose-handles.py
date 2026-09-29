"""No attach: owned fixture + describe/stop worker control; never sends prepare."""
import hashlib,json,subprocess
from pathlib import Path
root=Path(__file__).resolve().parents[3]
out=Path(__file__).parent/'handle-controls-01'
out.mkdir(exist_ok=False)
host=root/'build/v0.3-n4-20260929/handle-diagnostic/trace-bringup-host.exe'
fixture=root/'build/v0.3-n4-20260929/fixtures-x64/Release/trace_fixture.exe'
worker=root/'build/v0.3-n4-20260929/worker/analyzer-trace-worker.exe'
record={'status':'FAIL','realAttach':'NOT_RUN','inputs':[{'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in (host,fixture,worker,Path(__file__))]}
target=None
try:
    target=subprocess.Popen([str(fixture)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,creationflags=subprocess.CREATE_NO_WINDOW)
    ready=json.loads(target.stdout.readline());record['ready']=ready
    assert ready['pid']==target.pid
    for mode in ('worker20',):
        result=subprocess.run([str(host),str(target.pid),str(fixture),str(worker),str(out/mode),'--'+mode],capture_output=True,timeout=45)
        (out/(mode+'.stdout.log')).write_bytes(result.stdout);(out/(mode+'.stderr.log')).write_bytes(result.stderr)
        assert result.returncode==0
    record['status']='PASS'
finally:
    if target is not None:
        target.stdin.write('q\n');target.stdin.flush();record['targetExitCode']=target.wait(timeout=5)
    (out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps(record,indent=2))


