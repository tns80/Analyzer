"""Actual controlled fixture + explicit compiled identity TEST_SEAM, never fake attach."""
import argparse
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
from trace_bringup import line,pump,sha


def main():
    parser=argparse.ArgumentParser()
    for name in ("host","worker","fixture","gate","output"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--fault",required=True,choices=("nonce","ticks","path","arch"))
    args=parser.parse_args()
    host,worker,fixture=[p.resolve() for p in (args.host,args.worker,args.fixture)]
    gate=json.loads(args.gate.read_text())
    if gate["status"]!="PASS":raise ValueError("incremental gate required")
    for r in gate["inputs"]:
        if sha(Path(r["path"]))!=r["sha256"]:raise ValueError("changed input: "+r["path"])
    for path in (host,worker,fixture,Path(__file__).resolve()):
        if not any(Path(r["path"])==path and r["sha256"]==sha(path) for r in gate["inputs"]):raise ValueError("unlocked input: "+str(path))
    script=worker.parent/"trace_agent_compiled.js"
    if "// Explicit compiled TEST_SEAM: "+args.fault not in script.read_text():raise ValueError("wrong fixed negative-test worker")
    args.output.mkdir(parents=True,exist_ok=False)
    result={"status":"FAIL","kind":"REAL_OS_CONTROLLED_FIXTURE_WITH_COMPILED_HANDSHAKE_TEST_SEAM","fault":args.fault,
        "workerSha256":sha(worker),"hostSha256":sha(host),"fixtureSha256":sha(fixture),"gateSha256":sha(args.gate)}
    target=driver=None;messages=queue.Queue()
    try:
        with (args.output/"fixture.jsonl").open("w",encoding="utf-8") as log, (args.output/"stderr.log").open("w",encoding="utf-8") as error_log, (args.output/"host.stdout.log").open("w",encoding="utf-8") as host_log:
            target=subprocess.Popen([str(fixture)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=error_log,text=True,encoding="utf-8",creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=pump,args=(target.stdout,messages),daemon=True).start()
            ready=line(messages,log);result["ready"]=ready
            if ready["pid"]!=target.pid or ready["path"].lower()!=str(fixture).lower():raise RuntimeError("wrong fixture identity")
            def command(value):
                target.stdin.write(value+"\n");target.stdin.flush();return line(messages,log)
            before=command("h")
            driver=subprocess.Popen([str(host),str(target.pid),str(fixture),str(worker),str(args.output.resolve()/"session")],stdout=host_log,stderr=error_log,creationflags=subprocess.CREATE_NO_WINDOW)
            code=driver.wait(timeout=15)
            session=json.loads((args.output/"session/result.json").read_text())
            if code!=1 or session.get("backendError",{}).get("code")!="TARGET_IDENTITY_MISMATCH" or session["backendError"]["stage"]!="identity":raise RuntimeError("handshake not rejected at identity stage")
            if session["events"] or session["modelEventCount"] or not session["sameLeaseBeforeAttach"] or not session["sameLeaseAfterDetach"] or session["cleanup"]["cleanupStatus"]!="complete":raise RuntimeError("mismatch produced events or unconfirmed cleanup")
            frames=[json.loads(s)["frame"] for s in (args.output/"session/wire.jsonl").read_text().splitlines()]
            if any(f["opcode"] in ("ready","coverage","eventBatch") for f in frames):raise RuntimeError("mismatch reached registration/recording")
            time.sleep(.1);after=command("h");call=command("g")
            if after["value"]<=before["value"] or call["expectedCount"]!=1:raise RuntimeError("target not functioning")
            target.stdin.write("q\n");target.stdin.flush()
            result.update(backendError=session["backendError"],heartbeatBefore=before,heartbeatAfter=after,postDetachCall=call,targetExitCode=target.wait(timeout=5))
            if result["targetExitCode"]!=0:raise RuntimeError("abnormal target exit")
            result["status"]="PASS"
    except Exception as error:result["error"]=str(error)
    finally:
        if driver is not None and driver.poll() is None:driver.kill();driver.wait(timeout=5)
        if target is not None:
            if target.poll() is None:
                try:target.stdin.write("q\n");target.stdin.flush();target.wait(timeout=5)
                except Exception as error:result["cleanupError"]=str(error)
            result["finalTargetExitCode"]=target.poll()
        (args.output/"result.json").write_text(json.dumps(result,indent=2)+"\n")
    print(args.fault,result["status"],result.get("error",""))
    raise SystemExit(0 if result["status"]=="PASS" else 1)


if __name__=="__main__":main()
