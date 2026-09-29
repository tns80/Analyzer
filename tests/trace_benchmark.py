"""Five low-volume paired GetLocalTime timings per architecture, before threshold freeze.

Each pair uses the same live owned fixture, two native warmup calls, 16 native
timed calls, one traced warmup, then 16 traced timed calls. No high-frequency
stress, full profile, arbitrary API or resource/performance PASS claim.
"""
import argparse
import json
import math
from pathlib import Path
import platform
import queue
import statistics
import subprocess
import threading
import time
from trace_bringup import line, pump, sha


def run(host, worker, fixture, directory):
    directory.mkdir(parents=True, exist_ok=False)
    target = driver = None
    target_messages, host_messages = queue.Queue(), queue.Queue()
    result = {"executionStatus": "FAIL", "kind": "REAL_OS_PAIRED_LOW_VOLUME_TIMING",
              "fixtureSha256": sha(fixture), "hostSha256": sha(host), "workerSha256": sha(worker)}
    try:
        with (directory / "fixture.jsonl").open("w", encoding="utf-8") as target_log, \
             (directory / "host.jsonl").open("w", encoding="utf-8") as host_log, \
             (directory / "fixture.stderr.log").open("w", encoding="utf-8") as target_error, \
             (directory / "host.stderr.log").open("w", encoding="utf-8") as host_error:
            target = subprocess.Popen([str(fixture)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=target_error,
                                      text=True, encoding="utf-8", creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=pump, args=(target.stdout, target_messages), daemon=True).start()
            ready = line(target_messages, target_log)
            if ready["kind"] != "ready" or ready["pid"] != target.pid or ready["path"].lower() != str(fixture).lower():
                raise RuntimeError("fixture ready identity mismatch")
            result["ready"] = ready
            def command(value):
                target.stdin.write(value + "\n"); target.stdin.flush()
                return line(target_messages, target_log)
            command("g"); command("g")
            baseline = command("b")
            result["baseline"] = baseline
            before = command("h")
            driver = subprocess.Popen([str(host), str(target.pid), str(fixture), str(worker), str(directory.resolve() / "session"), "--fixed-timing-17"],
                                      stdout=subprocess.PIPE, stderr=host_error, text=True, encoding="utf-8",
                                      creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=pump, args=(driver.stdout, host_messages), daemon=True).start()
            recording = line(host_messages, host_log)
            if recording["kind"] != "recording" or recording["pid"] != target.pid:
                raise RuntimeError("recording barrier missing")
            warmup = command("g")
            traced = command("b")
            result["warmup"], result["traced"] = warmup, traced
            detached = line(host_messages, host_log)
            if detached != {"kind": "detached", "status": "PASS"} or driver.wait(timeout=5) != 0:
                raise RuntimeError("host did not detach cleanly")
            session = json.loads((directory / "session/result.json").read_text())
            if session["status"] != "PASS" or len(session["events"]) != 17 or session["loss"]["droppedKnown"] != 0 or session["loss"]["lossUnknown"]:
                raise RuntimeError("missing events/loss in measured loop")
            for index, event in enumerate(session["events"]):
                oracle = warmup if index == 0 else traced
                if (event["pid"] != oracle["pid"] or event["tid"] != oracle["tid"] or event["api"] != "GetLocalTime" or
                    event["sequence"] != str(index + 1) or event["callerModulePath"].lower() != str(fixture).lower() or
                    event["creationTimeTicks"] != ready["creationTimeTicks"] or event["architecture"] != ready["architecture"]):
                    raise RuntimeError("independent timed-loop oracle mismatch")
            if baseline["expectedCount"] != 16 or traced["expectedCount"] != 16 or baseline["qpcFrequency"] != traced["qpcFrequency"]:
                raise RuntimeError("timing counter/count mismatch")
            frequency = int(baseline["qpcFrequency"])
            result["baselineUsPerEntry"] = int(baseline["qpcTicks"]) * 1e6 / frequency / 16
            result["tracedUsPerEntry"] = int(traced["qpcTicks"]) * 1e6 / frequency / 16
            result["addedUsPerEntry"] = result["tracedUsPerEntry"] - result["baselineUsPerEntry"]
            result["rawEventCount"] = 17
            after = command("h")
            post = command("g")
            if after["value"] <= before["value"] or post["totalCalls"] != traced["totalCalls"] + 1:
                raise RuntimeError("target survival/function oracle failure")
            result["heartbeatBefore"], result["heartbeatAfter"], result["postDetachCall"] = before, after, post
            target.stdin.write("q\n"); target.stdin.flush()
            result["targetExitCode"] = target.wait(timeout=5)
            if result["targetExitCode"] != 0:
                raise RuntimeError("abnormal target exit")
            result["executionStatus"] = "PASS"
    except Exception as error:
        result["error"] = str(error)
    finally:
        if driver is not None and driver.poll() is None:
            driver.kill(); driver.wait(timeout=5)
            result["driverWatchdog"] = "triggered"
        if target is not None:
            if target.poll() is None:
                try:
                    target.stdin.write("q\n"); target.stdin.flush(); target.wait(timeout=5)
                except Exception as error:
                    result["targetCleanupError"] = str(error)
            result["finalTargetExitCode"] = target.poll()
        (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser()
    for name in ("host", "worker", "fixture64", "fixture86", "gate", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    host, worker, fixture64, fixture86 = [p.resolve() for p in (args.host,args.worker,args.fixture64,args.fixture86)]
    gate = json.loads(args.gate.read_text())
    if gate["status"] != "PASS":
        raise ValueError("current incremental gate required")
    for record in gate["inputs"]:
        if sha(Path(record["path"])) != record["sha256"]:
            raise ValueError("gate input changed: " + record["path"])
    for path in (host,worker,fixture64,fixture86,Path(__file__).resolve()):
        if not any(Path(r["path"]) == path and r["sha256"] == sha(path) for r in gate["inputs"]):
            raise ValueError("benchmark input not locked: " + str(path))
    args.output.mkdir(parents=True,exist_ok=False)
    record = {"executionStatus":"PASS", "performanceAcceptance":"NOT_RUN", "thresholdFreeze":"NOT_RUN",
              "platform":platform.platform(), "processor":platform.processor(), "gateSha256":sha(args.gate),
              "method":"QPC in owned fixture around fixed 16-call loop; same process before/after attach; two native warmups and one traced warmup. Callback work included; asynchronous host delivery/cleanup excluded.",
              "percentileMethod":"nearest-rank p95 over five pair means", "provisionalBudgetUsPerEntry":100,
              "limitations":"Short low-volume engineering baseline, not stress. No Private Bytes/control-host comparison or 20-cycle leak acceptance here. Budgets remain provisional.", "architectures":{}}
    for arch,fixture in (("x64",fixture64),("x86",fixture86)):
        results = []
        for i in range(1,6):
            result = run(host,worker,fixture,args.output / (arch + "-pair-" + str(i)))
            results.append(result)
            print(arch,i,result["executionStatus"],result.get("addedUsPerEntry",result.get("error")),flush=True)
            if result["executionStatus"] != "PASS":
                record["executionStatus"]="FAIL"
                break
        entry = {"pairs":results}
        if all(r["executionStatus"] == "PASS" for r in results):
            values = sorted(r["addedUsPerEntry"] for r in results)
            entry["addedUsPerEntry"]={"min":min(values),"median":statistics.median(values),"p95":values[math.ceil(.95*len(values))-1],"max":max(values)}
            entry["aboveProvisionalMedianBudget"]=statistics.median(values)>100
        record["architectures"][arch]=entry
        (args.output/"baseline.json").write_text(json.dumps(record,indent=2)+"\n")
        if record["executionStatus"] != "PASS":
            break  # No subsequent attach after an unexplained behavioral failure.
    raise SystemExit(0 if record["executionStatus"] == "PASS" else 1)


if __name__ == "__main__":
    main()
