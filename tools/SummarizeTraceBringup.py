"""Validate saved N3B run evidence and write a truthful, resumable partial result."""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import platform


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    runs = []
    for name in ("x64-run-02", "x86-run-02", "x64-idle-01", "x86-idle-01"):
        run = evidence / name
        result = load(run / "result.json")
        session = load(run / "session/result.json")
        observer = load(run / "session/observer.json")
        wire = [json.loads(s) for s in (run / "session/wire.jsonl").read_text().splitlines()]
        assert result["status"] == session["status"] == "PASS"
        assert result["finalTargetExitCode"] == 0 and session["workerExitCode"] == 0
        assert session["sameLeaseBeforeAttach"] and session["sameLeaseAfterDetach"] and session["targetAliveAfterDetach"]
        assert session["modelEventCount"] == len(session["events"]) == 1
        event = session["events"][0]
        assert event["pid"] == result["oracle"]["pid"] and event["tid"] == result["oracle"]["tid"]
        assert event["processEvidenceId"] in {e["id"] for e in observer["evidence"]}
        assert session["loss"]["droppedKnown"] == 0 and session["loss"]["lossUnknown"] is False
        assert event["bindingId"] == session["binding"]["bindingId"] == session["closedCoverage"]["bindingId"]
        assert session["closedCoverage"]["sequenceFirst"] == session["closedCoverage"]["sequenceLast"] == "1"
        for direction in ("host-worker", "worker-host"):
            frames = [r["frame"] for r in wire if r["direction"] == direction]
            assert [f["batchSequence"] for f in frames] == list(range(1, len(frames) + 1))
        def notice(opcode):
            return next(r for r in wire if r["direction"] == "worker-host" and r["frame"]["opcode"] == opcode)
        ready, attempt = notice("ready"), notice("attachAttemptStarted")
        binding_ack = next(r for r in wire if r["direction"] == "host-worker" and r["frame"]["opcode"] == "ack" and "bindingId" in r["frame"]["body"])
        assert wire.index(attempt) < wire.index(ready) < wire.index(binding_ack) < wire.index(notice("coverage")) < wire.index(notice("eventBatch"))
        stop = next(r for r in wire if r["direction"] == "host-worker" and r["frame"]["opcode"] == "stop")
        leases = [r for r in wire if r["direction"] == "host-worker" and r["frame"]["opcode"] == "start" and r["frame"]["body"].get("phase") == "lease"]
        if "idle" in name:
            assert len(leases) >= 4 and result["heartbeatDuringRecording"]["value"] > result["heartbeatBefore"]["value"]
        runs.append({"run": name, "status": "PASS", "architecture": result["ready"]["architecture"],
            "pid": result["ready"]["pid"], "creationTimeTicks": result["ready"]["creationTimeTicks"],
            "eventCount": 1, "hostLeaseFrames": len(leases), "fixture": result["fixture"], "worker": result["worker"], "host": result["host"],
            "rawTimingsMs": {"attemptNoticeToReady": (instant(ready["at"]) - instant(attempt["at"])).total_seconds() * 1000,
                "observedAtToFirstHostAcceptance": (instant(event["receivedAt"]) - instant(event["observedAt"])).total_seconds() * 1000,
                "stopToSessionStopped": (instant(notice("sessionStopped")["at"]) - instant(stop["at"])).total_seconds() * 1000},
            "evidence": [{"path": str(p), "sha256": sha(p)} for p in sorted(run.rglob("*")) if p.is_file()]})
    summary = {"package": "V03-N3B", "status": "BLOCKED", "implementationState": "PARTIAL",
        "reason": "Waiting for user-provided restricted owned fixture PID/path for mandatory real attach-denial check; no target ACL changes authorized.",
        "n2Checkpoint": "41cf079", "n3aCheckpoint": "fbf7907", "n2": "PASS", "n3a": "PASS",
        "platform": platform.platform(), "runs": runs, "PB-003": "PASS", "PB-004": "PASS",
        "PB-005-real-entry-portion": "PASS", "PB-007-same-lease-positive-portion": "PASS", "PB-008-normal-cleanup-portion": "PASS",
        "PB-005-008-final-close": "NOT_RUN", "TR-005-real-denial": "BLOCKED", "wrongHandshakeCases": "NOT_RUN",
        "pairedPerformanceBaseline": "NOT_RUN", "thresholdFreeze": "NOT_RUN", "commercialApps": "NOT_RUN", "N3BCheckpoint": "NOT_RUN",
        "timingLimitations": "Initial single-call wall-clock preparation/delivery/cleanup observations only. Not function-entry overhead, five-pair performance baseline, Private Bytes sampling, resource-cycle acceptance or frozen thresholds.",
        "next": "Obtain fresh PID/path of the restricted owned fixture; re-observe identity and same lease. Verify current audit-04 hashes before a denial attempt. Do not reuse any PID in past successful runs. No N3A/N2 rerun or full Frida build.",
        "remaining": ["real identity-verified backend attach-denial oracle, no escalation/retry and survival",
            "N3B/N4 paired performance baseline and N4 threshold freeze", "N4 owned-DLL caller, wrong-handshake and bring-up closure",
            "N3B PASS checkpoint/push only after its mandatory gate is satisfied"]}
    denial_path = evidence / "x64-denial-01/result.json"
    baseline_path = evidence / "paired-baseline-01/baseline.json"
    if denial_path.exists() and baseline_path.exists():
        denial, baseline = load(denial_path), load(baseline_path)
        assert denial["status"] == "PASS" and denial["backendError"]["code"] == "ATTACH_DENIED"
        assert denial["daclBefore"] == denial["daclAfter"] and denial["finalTargetExitCode"] == 0
        assert baseline["executionStatus"] == "PASS" and baseline["performanceAcceptance"] == "NOT_RUN"
        for arch in ("x64", "x86"):
            pairs = baseline["architectures"][arch]["pairs"]
            assert len(pairs) == 5 and all(p["executionStatus"] == "PASS" and p["rawEventCount"] == 17 and p["targetExitCode"] == 0 for p in pairs)
        summary.update(status="PASS", implementationState="COMPLETE", reason="Minimal N3B real link, identity lease, denial and paired timing baseline executed; N4 bring-up closure remains separate.")
        summary["TR-005-real-denial"]="PASS"
        summary["pairedPerformanceBaseline"]="PASS"
        summary["denialEvidence"]={"path":str(denial_path),"sha256":sha(denial_path)}
        summary["baselineEvidence"]={"path":str(baseline_path),"sha256":sha(baseline_path)}
        summary["timingLimitations"]="Five same-process paired 16-call QPC measurements per architecture, including callback work; host delivery excluded. This is baseline data, not threshold freeze or full TR-046 acceptance. Private Bytes/control-host comparison and 20-cycle resources remain N4."
        summary["next"]="Create independent N3B checkpoint/push, then V03-N4 owned-DLL caller, wrong-handshake cases, normalized closure, resource baseline and threshold freeze. All PB and freeze precede N5."
        summary["remaining"]=["N4 PB-005/006/007/008 closure", "N4 resource measurements and threshold freeze", "full mandatory TR / real apps / release NOT_RUN"]
    (evidence / "n3b-result.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({"evidenceValidation": "PASS", "runs": len(runs), "packageStatus": summary["status"],
                      "reason": summary["reason"]}, indent=2))


if __name__ == "__main__":
    main()
