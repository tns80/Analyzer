"""Fresh N4 one warmup + twenty measured sessions. Never reuse old 20-cycle data.

One persistent host and one owned target per architecture. A separate same
binary Observer-only 1+20-cycle host is the control. Windows Private Bytes only;
sampling is explicitly an estimate, not a continuous peak guarantee.
"""
import argparse
import ctypes as c
from ctypes import wintypes as w
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
from trace_bringup import line,pump,sha
from trace_resource_rules import evaluate


class Counters(c.Structure):
    _fields_=[("cb",w.DWORD),("faults",w.DWORD)]+[(name,c.c_size_t) for name in
        ("peakWorkingSet","workingSet","peakPagedPool","pagedPool","peakNonPagedPool","nonPagedPool","pagefile","peakPagefile","privateBytes")]


query=c.WinDLL("psapi",use_last_error=True).GetProcessMemoryInfo
query.restype=w.BOOL;query.argtypes=[w.HANDLE,c.POINTER(Counters),w.DWORD]


def memory(process):
    counters=Counters();counters.cb=c.sizeof(counters)
    if not query(int(process._handle),c.byref(counters),c.sizeof(counters)):raise c.WinError(c.get_last_error())
    return counters.privateBytes


def main():
    parser=argparse.ArgumentParser()
    for name in ("host","worker","fixture","gate","output"):parser.add_argument(name,type=Path)
    args=parser.parse_args();host,worker,fixture=[p.resolve() for p in (args.host,args.worker,args.fixture)]
    gate=json.loads(args.gate.read_text())
    if gate["status"]!="PASS":raise ValueError("current gate required")
    for r in gate["inputs"]:
        if sha(Path(r["path"]))!=r["sha256"]:raise ValueError("gate input changed: "+r["path"])
    for path in (host,worker,fixture,Path(__file__).resolve()):
        if not any(Path(r["path"])==path and r["sha256"]==sha(path) for r in gate["inputs"]):raise ValueError("unlocked input: "+str(path))
    args.output.mkdir(parents=True,exist_ok=False)
    result={"executionStatus":"FAIL","thresholdFreeze":"NOT_RUN","performanceAcceptance":"NOT_RUN",
        "kind":"REAL_OS_ONE_WARMUP_TWENTY_MEASURED_WITH_OBSERVER_CONTROL","workerSha256":sha(worker),"hostSha256":sha(host),"fixtureSha256":sha(fixture),
        "gateSha256":sha(args.gate),"sampleIntervalMs":10,"samples":[],"targetAfterCycles":[],
        "limitations":"Private Bytes sampled at nominal 10ms externally, 5ms in host pipe wait; scheduler/API/prepare gaps may miss peaks. Target creator handle used only by oracle. No high-frequency API workload."}
    target=driver=None;target_messages=queue.Queue();stop_sample=threading.Event();sampler=None
    try:
        with (args.output/"fixture.jsonl").open("w",encoding="utf-8") as target_log, (args.output/"stderr.log").open("w",encoding="utf-8") as error_log:
            target=subprocess.Popen([str(fixture)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=error_log,text=True,encoding="utf-8",creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=pump,args=(target.stdout,target_messages),daemon=True).start()
            ready=line(target_messages,target_log);result["ready"]=ready
            if ready["pid"]!=target.pid or ready["path"].lower()!=str(fixture).lower():raise RuntimeError("wrong target")
            def command(value):target.stdin.write(value+"\n");target.stdin.flush();return line(target_messages,target_log)
            command("g");command("g")
            result["targetInitialPrivateBytes"]=memory(target)
            previous_heartbeat=command("h")["value"]
            for mode in ("observe21","cycle21"):
                messages=queue.Queue()
                with (args.output/(mode+".jsonl")).open("w",encoding="utf-8") as log:
                    driver=subprocess.Popen([str(host),str(target.pid),str(fixture),str(worker),str(args.output.resolve()/mode),"--"+mode],
                        stdout=subprocess.PIPE,stderr=error_log,text=True,encoding="utf-8",creationflags=subprocess.CREATE_NO_WINDOW)
                    threading.Thread(target=pump,args=(driver.stdout,messages),daemon=True).start()
                    stop_sample.clear()
                    def sample():
                        while not stop_sample.is_set():
                            try:result["samples"].append({"mode":mode,"monotonicNs":time.perf_counter_ns(),"hostPrivateBytes":memory(driver),"targetPrivateBytes":memory(target)})
                            except OSError:pass  # Exit race; the limitations/actual sample count are retained.
                            stop_sample.wait(.01)
                    sampler=threading.Thread(target=sample,daemon=True);sampler.start()
                    for cycle in range(1,22):
                        message=line(messages,log)
                        if mode=="observe21":
                            if message["kind"]!="observed":raise RuntimeError("Observer control missing")
                        else:
                            if message["kind"]!="recording" or message["pid"]!=target.pid:raise RuntimeError("recording missing")
                            oracle=command("g")
                            detached=line(messages,log)
                            if detached!={"kind":"detached","status":"PASS"}:raise RuntimeError("detach missing")
                            phase="warmup" if cycle==1 else "measured-"+str(cycle-1)
                            session_path=args.output/mode/phase/"result.json"
                            # Host emits detached just after saving result; its local session then destructs.
                            session=json.loads(session_path.read_text())
                            event=session["events"][0]
                            if (len(session["events"])!=1 or event["pid"]!=oracle["pid"] or event["tid"]!=oracle["tid"] or
                                event["creationTimeTicks"]!=ready["creationTimeTicks"] or event["architecture"]!=ready["architecture"] or
                                session["status"]!="PASS" or not session["sameLeaseBeforeAttach"] or not session["sameLeaseAfterDetach"] or
                                session["cleanup"]["cleanupStatus"]!="complete" or session["workerExitCode"]!=0 or
                                session["loss"]["droppedKnown"] or session["loss"]["lossUnknown"]):raise RuntimeError("cycle event/identity/lease/cleanup oracle mismatch")
                            heartbeat=command("h")
                            if heartbeat["value"]<=previous_heartbeat:raise RuntimeError("target heartbeat stalled")
                            previous_heartbeat=heartbeat["value"]
                            result["targetAfterCycles"].append({"cycle":cycle,"phase":phase,"oracle":oracle,"privateBytes":memory(target),"heartbeat":heartbeat})
                    if line(messages,log)!={"kind":"cyclesComplete","status":"PASS"} or driver.wait(timeout=5)!=0:raise RuntimeError("persistent host cycles failed")
                    stop_sample.set();sampler.join();sampler=None
            control=json.loads((args.output/"observe21/cycles.json").read_text())
            trace=json.loads((args.output/"cycle21/cycles.json").read_text())
            if control["status"]!="PASS" or trace["status"]!="PASS":raise RuntimeError("cycles incomplete")
            control_peak=max(s["hostPrivateBytes"] for s in result["samples"] if s["mode"]=="observe21")
            trace_peak=max(s["hostPrivateBytes"] for s in result["samples"] if s["mode"]=="cycle21")
            target_peak=max(s["targetPrivateBytes"] for s in result["samples"] if s["mode"]=="cycle21")
            workers=[json.loads((args.output/"cycle21"/("warmup" if i==0 else "measured-"+str(i))/"result.json").read_text())["resourceSamples"] for i in range(21)]
            if any(w["samples"]==0 or w["workerPrivatePeakEstimate"]==0 for w in workers):raise RuntimeError("missing worker resource samples")
            result["measurements"]={"observerHostPeakEstimate":control_peak,"traceHostPeakEstimate":trace_peak,
                "hostTraceIncrementEstimate":max(0,trace_peak-control_peak),"agentIncrementEstimate":max(0,target_peak-result["targetInitialPrivateBytes"]),
                "workerAbsolutePeakEstimate":max(w["workerPrivatePeakEstimate"] for w in workers),
                "hostHandlesBefore":trace["before"]["handles"],"hostHandlesAfterWarmup":trace["cycles"][0]["after"]["handles"],"hostHandlesAfterMeasured20":trace["cycles"][-1]["after"]["handles"],
                "hostPrivateBytesBefore":trace["before"]["privateBytes"],"hostPrivateBytesAfterWarmup":trace["cycles"][0]["after"]["privateBytes"],
                "hostPrivateBytesAfterMeasured20":trace["cycles"][-1]["after"]["privateBytes"],"workerSamples":workers}
            result["hostCycles"]=trace;result["observerControlCycles"]=control
            post=command("g");result["postCyclesCall"]=post
            target.stdin.write("q\n");target.stdin.flush();result["targetExitCode"]=target.wait(timeout=5)
            if result["targetExitCode"]!=0:raise RuntimeError("target natural exit failed")
            result["executionStatus"]="PASS"
            result["budgetEvaluation"]=evaluate(trace,result["measurements"])
    except Exception as error:result["error"]=str(error)
    finally:
        stop_sample.set()
        if sampler is not None:sampler.join(timeout=2)
        if driver is not None and driver.poll() is None:driver.kill();driver.wait(timeout=5)
        if target is not None:
            if target.poll() is None:
                try:target.stdin.write("q\n");target.stdin.flush();target.wait(timeout=5)
                except Exception as error:result["cleanupError"]=str(error)
            result["finalTargetExitCode"]=target.poll()
        (args.output/"result.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("samples","hostCycles","observerControlCycles","measurements")},indent=2))
    if "measurements" in result:print(json.dumps({k:v for k,v in result["measurements"].items() if k!="workerSamples"},indent=2))
    raise SystemExit(0 if result["executionStatus"]=="PASS" and result.get("budgetEvaluation",{}).get("status")=="PASS" else 1)


if __name__=="__main__":main()
