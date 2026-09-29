"""Owned fixture oracle for N3B. Requires the exact current incremental gate.

Does not kill a target on failure; stdin q/EOF requests normal fixture shutdown.
Does not accept commercial applications or alternative agent scripts.
"""
import argparse
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import threading
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pump(stream, output):
    for line in stream:
        output.put(line)
    output.put(None)


def line(messages, log, timeout=15):
    value = messages.get(timeout=timeout)
    if value is None:
        raise RuntimeError("unexpected process output EOF")
    log.write(value)
    log.flush()
    return json.loads(value)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("host", type=Path)
    parser.add_argument("worker", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("gate", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--idle-before-call", type=float, default=0.0,
                        help="0..2.5 seconds of idle recording to exercise the independent lease heartbeat")
    parser.add_argument("--caller", choices=("exe","dll"),default="exe")
    args = parser.parse_args()
    if not 0 <= args.idle_before_call <= 2.5:
        raise ValueError("idle bring-up interval must remain within the five-second budget")
    host, worker, fixture = [p.resolve() for p in (args.host, args.worker, args.fixture)]
    if fixture.name != "trace_fixture.exe":
        raise ValueError("Only the owned fixture is supported")
    gate = json.loads(args.gate.read_text())
    if gate["status"] != "PASS" or gate["realAttach"] != "NOT_RUN":
        raise ValueError("incremental pre-attach gate required")
    for record in gate["inputs"]:
        if sha(Path(record["path"])) != record["sha256"]:
            raise ValueError("incremental gate input changed: " + record["path"])
    for path in (host, worker, fixture):
        if not any(Path(r["path"]) == path and r["sha256"] == sha(path) for r in gate["inputs"]):
            raise ValueError("binary is not in the gate: " + str(path))
    args.output.mkdir(parents=True, exist_ok=False)
    result = {"status": "FAIL", "kind": "REAL_OS_CONTROLLED_FIXTURE", "startedAt": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
              "host": {"path": str(host), "sha256": sha(host)}, "worker": {"path": str(worker), "sha256": sha(worker)},
              "fixture": {"path": str(fixture), "sha256": sha(fixture)}, "gateSha256": sha(args.gate)}
    target = driver = None
    target_messages, host_messages = queue.Queue(), queue.Queue()
    try:
        with (args.output / "fixture.jsonl").open("w", encoding="utf-8") as target_log, \
             (args.output / "host.jsonl").open("w", encoding="utf-8") as host_log, \
             (args.output / "fixture.stderr.log").open("w", encoding="utf-8") as target_error, \
             (args.output / "host.stderr.log").open("w", encoding="utf-8") as host_error:
            target = subprocess.Popen([str(fixture)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=target_error,
                                      text=True, encoding="utf-8", creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=pump, args=(target.stdout, target_messages), daemon=True).start()
            ready = line(target_messages, target_log)
            if ready["kind"] != "ready" or ready["pid"] != target.pid or ready["path"].lower() != str(fixture).lower():
                raise RuntimeError("fixture ready identity mismatch")
            result["ready"] = ready
            def command(value):
                target.stdin.write(value + "\n")
                target.stdin.flush()
                return line(target_messages, target_log)
            before = command("h")
            driver = subprocess.Popen([str(host), str(target.pid), str(fixture), str(worker), str(args.output.resolve() / "session")],
                                      stdout=subprocess.PIPE, stderr=host_error, text=True, encoding="utf-8",
                                      creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=pump, args=(driver.stdout, host_messages), daemon=True).start()
            recording = line(host_messages, host_log)
            if recording["kind"] != "recording" or recording["pid"] != target.pid:
                raise RuntimeError("no recording barrier")
            if args.idle_before_call:
                time.sleep(args.idle_before_call)
                during = command("h")
                result["idleRecordingSeconds"] = args.idle_before_call
                result["heartbeatDuringRecording"] = during
                if during["value"] <= before["value"]:
                    raise RuntimeError("target heartbeat stalled during idle recording")
            oracle = command("d" if args.caller=="dll" else "g")
            result["oracle"] = oracle
            detached = line(host_messages, host_log)
            if detached != {"kind": "detached", "status": "PASS"} or driver.wait(timeout=5) != 0:
                raise RuntimeError("host did not detach cleanly")
            session = json.loads((args.output / "session/result.json").read_text())
            event = session["events"][0]
            identity = session["identity"]
            if (session["status"] != "PASS" or len(session["events"]) != 1 or event["pid"] != oracle["pid"] or
                event["tid"] != oracle["tid"] or event["api"] != "GetLocalTime" or oracle["expectedCount"] != 1 or
                event["callerModulePath"].lower() != str(fixture.with_name("trace_caller.dll") if args.caller=="dll" else fixture).lower() or identity["creationTimeTicks"] != ready["creationTimeTicks"] or
                identity["runtimeArchitecture"] != ready["architecture"] or event["processEvidenceId"] != identity["processEvidenceId"]):
                raise RuntimeError("independent fixture/event/Observer oracle mismatch")
            if "callerModules" in ready:
                module_name="trace_caller.dll" if args.caller=="dll" else "trace_fixture.exe"
                module=ready["callerModules"][module_name]
                base,address,rva=int(module["base"],16),int(event["callerAddress"],16),int(event["callerRva"],16)
                if event["callerModule"].lower()!=module_name or not base<=address<base+module["size"] or rva!=address-base:
                    raise RuntimeError("independent pre-attach module base/size/RVA mismatch")
                result["callerRvaOracle"]={"module":module_name,"base":module["base"],"size":module["size"],
                    "returnAddress":event["callerAddress"],"rva":event["callerRva"],"status":"PASS"}
            time.sleep(0.1)
            after = command("h")
            result["heartbeatBefore"], result["heartbeatAfter"] = before, after
            if after["value"] <= before["value"]:
                raise RuntimeError("target heartbeat did not advance")
            post = command("g")
            result["postDetachCall"] = post
            if post["totalCalls"] != oracle["totalCalls"] + 1:
                raise RuntimeError("post-detach function did not execute")
            target.stdin.write("q\n"); target.stdin.flush()
            code = target.wait(timeout=5)
            result["targetExitCode"] = code
            if code != 0:
                raise RuntimeError("target did not exit naturally with zero")
            result["status"] = "PASS"
    except Exception as error:
        result["error"] = str(error)
    finally:
        if driver is not None and driver.poll() is None:
            # Exact owned driver; its Job closes the worker, never the fixture.
            driver.kill(); driver.wait(timeout=5)
            result["driverWatchdog"] = "triggered"
        if target is not None:
            if target.poll() is None:
                try:
                    target.stdin.write("q\n"); target.stdin.flush()
                    target.wait(timeout=5)
                except Exception as error:
                    result["targetCleanupError"] = str(error)
            result["finalTargetExitCode"] = target.poll()
        (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
