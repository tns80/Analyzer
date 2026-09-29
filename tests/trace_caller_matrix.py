"""N4 real caller/thread oracle; independent fixture expectations and JSON hashes.

Only fixed owned-fixture commands. The pre-attach gate must cover every input.
No forced target termination, arbitrary scripts, privilege or ACL changes.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
from trace_bringup import sha, pump, line


def hashed(prefix, value):
    return prefix + hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                             separators=(",", ":")).encode("utf-8")).hexdigest()


def verify(session, oracle, ready, fixture):
    events, aggregates = session["events"], session["aggregates"]
    identity = session["identity"]
    assert session["status"] == "PASS" and session["sameLeaseBeforeAttach"] and session["sameLeaseAfterDetach"]
    assert session["targetAliveAfterDetach"] and session["workerExitCode"] == 0
    assert session["cleanup"]["cleanupStatus"] == "complete"
    assert identity["pid"] == ready["pid"] == oracle["pid"]
    assert identity["creationTimeTicks"] == ready["creationTimeTicks"]
    assert identity["runtimeArchitecture"] == ready["architecture"]
    assert oracle["year"] >= 2020
    assert not session.get("loss", {}).get("droppedKnown", 0) and not session.get("loss", {}).get("lossUnknown", False)
    expected = Counter({(x["tid"], x["module"], x["generation"]): x["count"] for x in oracle["expected"]})
    actual = Counter((e["tid"], e["callerModule"], e["callerGeneration"]) for e in events)
    assert actual == expected, (actual, expected)
    assert len({e["eventId"] for e in events}) == len(events)
    assert [int(e["sequence"]) for e in events] == list(range(1, len(events) + 1))
    assert int(session["closedCoverage"]["sequenceLast"]) == len(events)
    groups = defaultdict(list)
    for e in events:
        assert e["pid"] == identity["pid"] and e["api"] == "GetLocalTime"
        assert e["bindingId"] == session["binding"]["bindingId"]
        assert e["processEvidenceId"] == identity["processEvidenceId"]
        if e["callerModule"] is None:
            assert e["callerStatus"] == "unknown" and e["callerReason"] == "ADDRESS_NOT_IN_MODULE_SNAPSHOT"
            assert e["callerRva"] is None and e["callerModulePath"] is None and e["callerGeneration"] is None
        else:
            assert e["callerStatus"] == "matched" and e["callerReason"] is None
            assert e["callerModulePath"].lower() == str(fixture.with_name(e["callerModule"])).lower()
            row = next(x for x in oracle["expected"] if (x["tid"], x["module"], x["generation"]) ==
                       (e["tid"], e["callerModule"], e["callerGeneration"]))
            module = row.get("range", ready["callerModules"][e["callerModule"]])
            address, base = int(e["callerAddress"], 16), int(module["base"], 16)
            assert base <= address < base + module["size"] and int(e["callerRva"], 16) == address - base
        key = [e["sessionId"], e["processId"], e["tid"], e["bindingId"], e["api"], [e["api"]],
               e["callerAddress"], e["callerModulePath"], e["callerGeneration"], e["callerStatus"], "system_default_requested"]
        groups[hashed("ta:", key)].append(e)
    assert len(groups) == len(aggregates)
    assert sum(a["count"] for a in aggregates) == len(events)
    for a in aggregates:
        raw = sorted(groups[a["aggregateId"]], key=lambda e: int(e["sequence"]))
        first, last = raw[0], raw[-1]
        assert a["eventIds"] == [e["eventId"] for e in raw] and a["count"] == len(raw)
        assert a["countMeaning"] == "retained_entry_events" and a["coverageStatus"] == "complete"
        assert a["firstObservedAt"] == first["observedAt"] and a["lastObservedAt"] == last["observedAt"]
        evidence = {"source": "trace", "kind": "api_entry_observed", "method": "function_entry_interception",
                    "subject": {"processId": a["processId"], "pid": first["pid"], "tid": a["tid"], "bindingId": a["bindingId"]},
                    "observation": {"sessionId": a["sessionId"], "firstObservedAt": a["firstObservedAt"], "lastObservedAt": a["lastObservedAt"]},
                    "value": {k: a[k] for k in ("aggregateId", "eventIds", "count", "api", "apiCandidates", "timezoneContext", "callerStatus")},
                    "meaning": "api_entry_observed_in_window",
                    "provenance": {"backendDescriptorId": first["backendDescriptorId"], "processEvidenceId": first["processEvidenceId"]}}
        assert a["evidenceId"] == hashed("t:", evidence)


def main():
    p = argparse.ArgumentParser()
    for key in ("host", "worker", "fixture", "gate", "output"):
        p.add_argument(key, type=Path)
    p.add_argument("mode", choices=("three", "threads", "reload", "unmapped", "no-attach"))
    a = p.parse_args()
    host, worker, fixture = (getattr(a, name).resolve() for name in ("host", "worker", "fixture"))
    assert fixture.name == "trace_fixture.exe"
    gate = json.loads(a.gate.read_text(encoding="utf-8"))
    assert gate["status"] == "PASS" and gate["realAttach"] == "NOT_RUN"
    locked = {str(Path(r["path"]).resolve()): r["sha256"] for r in gate["inputs"]}
    for path, digest in locked.items():
        assert sha(Path(path)) == digest, path
    for path in (host, worker, fixture, Path(__file__).resolve()):
        assert locked[str(path)] == sha(path)
    a.output.mkdir(parents=True, exist_ok=False)
    result = {"status": "FAIL", "mode": a.mode, "kind": "REAL_OS_CONTROLLED_FIXTURE",
              "gateSha256": sha(a.gate), "binaries": {str(p): sha(p) for p in (host, worker, fixture)}}
    target = driver = None
    tq, hq = queue.Queue(), queue.Queue()
    try:
        with (a.output / "fixture.jsonl").open("w", encoding="utf-8") as tl, \
             (a.output / "host.jsonl").open("w", encoding="utf-8") as hl, \
             (a.output / "stderr.log").open("w", encoding="utf-8") as errors:
            target = subprocess.Popen([str(fixture)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                                      text=True, encoding="utf-8", creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=pump, args=(target.stdout, tq), daemon=True).start()
            ready = line(tq, tl)
            assert ready["pid"] == target.pid and ready["path"].lower() == str(fixture).lower()
            def command(c):
                target.stdin.write(c + "\n");target.stdin.flush()
                return line(tq, tl)
            before = command("h")
            if a.mode == "no-attach":
                result["oracles"] = [command(c) for c in "mtrj"]
                assert all(x["kind"] == "matrix" and x["year"] >= 2020 for x in result["oracles"])
                total = 46
            else:
                flag = [] if a.mode == "unmapped" else ["--caller-" + a.mode]
                driver = subprocess.Popen([str(host), str(target.pid), str(fixture), str(worker),
                                           str(a.output.resolve() / "session")] + flag,
                                          stdout=subprocess.PIPE, stderr=errors, text=True, encoding="utf-8",
                                          creationflags=subprocess.CREATE_NO_WINDOW)
                threading.Thread(target=pump, args=(driver.stdout, hq), daemon=True).start()
                assert line(hq, hl)["kind"] == "recording"
                oracle = command({"three": "m", "threads": "t", "reload": "r", "unmapped": "j"}[a.mode])
                assert line(hq, hl) == {"kind": "detached", "status": "PASS"}
                assert driver.wait(timeout=5) == 0
                session = json.loads((a.output / "session/result.json").read_text(encoding="utf-8"))
                verify(session, oracle, ready, fixture)
                result["oracle"] = oracle
                total = oracle["totalCalls"]
            time.sleep(0.1)
            after = command("h")
            assert after["value"] > before["value"]
            assert command("g")["totalCalls"] == total + 1
            result["heartbeatBefore"], result["heartbeatAfter"] = before, after
            target.stdin.write("q\n");target.stdin.flush()
            result["targetExitCode"] = target.wait(timeout=5)
            assert result["targetExitCode"] == 0
            result["status"] = "PASS"
    except Exception as error:
        result["error"] = repr(error)
    finally:
        if driver is not None and driver.poll() is None:
            driver.kill();driver.wait(timeout=5);result["driverWatchdog"] = True
        if target is not None:
            if target.poll() is None:
                try:
                    target.stdin.write("q\n");target.stdin.flush();target.wait(timeout=5)
                except Exception as error:
                    result["targetCleanupError"] = repr(error)
            result["finalTargetExitCode"] = target.poll()
        (a.output / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
