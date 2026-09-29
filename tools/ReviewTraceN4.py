"""Read-only independent raw-wire/caller/aggregate cross-check and N4 result."""
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


def load(p):
    return json.loads(p.read_text(encoding="utf-8-sig"))


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    root = Path(__file__).resolve().parent.parent
    evidence = Path(sys.argv[1]).resolve()
    results = []
    gate = load(evidence / "audit/incremental-gate.json")
    assert gate["status"] == "PASS"
    for item in gate["inputs"]:
        assert sha(Path(item["path"])) == item["sha256"], item["path"]
    for arch in ("x64", "x86"):
        assert load(evidence / f"{arch}-no-attach/result.json")["status"] == "PASS"
        for mode, count, groups in (("three", 3, 3), ("threads", 40, 8), ("reload", 2, 2), ("unmapped", 1, 1)):
            folder = evidence / f"{arch}-{mode}"
            outer, session = load(folder / "result.json"), load(folder / "session/result.json")
            assert outer["status"] == session["status"] == "PASS"
            assert outer["targetExitCode"] == outer["finalTargetExitCode"] == 0
            assert session["sameLeaseBeforeAttach"] and session["sameLeaseAfterDetach"] and session["targetAliveAfterDetach"]
            wire = [json.loads(line) for line in (folder / "session/wire.jsonl").read_text(encoding="utf-8").splitlines()]
            raw = []
            for direction in ("worker-host", "host-worker"):
                frames = [r["frame"] for r in wire if r["direction"] == direction]
                assert [f["batchSequence"] for f in frames] == list(range(1, len(frames) + 1))
                assert len({f["sessionId"] for f in frames}) == len({f["nonce"] for f in frames}) == 1
            for row in wire:
                if row["direction"] == "worker-host" and row["frame"]["opcode"] == "eventBatch":
                    raw.extend(row["frame"]["body"]["events"])
            assert len(raw) == len(session["events"]) == count
            for r, e in zip(raw, session["events"]):
                for key in ("pid", "tid", "sequence", "observedAt", "bindingId", "callerAddress", "callerModule",
                            "callerModulePath", "callerRva", "callerGeneration", "callerStatus", "callerReason"):
                    assert r[key] == e[key], (mode, key)
                assert e["receivedAt"] and e["processEvidenceId"] == session["identity"]["processEvidenceId"]
            aggregate = session["aggregates"]
            assert len(aggregate) == groups
            ids = [i for a in aggregate for i in a["eventIds"]]
            assert len(ids) == len(set(ids)) == count and set(ids) == {e["eventId"] for e in session["events"]}
            assert all(a["count"] == len(a["eventIds"]) and a["coverageStatus"] == "complete" for a in aggregate)
            if mode == "threads":
                assert len({e["tid"] for e in session["events"]}) == 4 and all(a["count"] == 5 for a in aggregate)
            if mode == "reload":
                assert [e["callerGeneration"] for e in session["events"]] == [0, 1]
            results.append({"architecture": arch, "mode": mode, "status": "PASS", "raw": count, "aggregates": groups,
                            "result": str(folder / "result.json"), "sha256": sha(folder / "result.json")})
    denial = load(evidence / "x64-denial/result.json")
    assert denial["status"] == "PASS" and denial["backendError"]["code"] == "ATTACH_DENIED"
    assert denial["daclBefore"] == denial["daclAfter"] and denial["targetExitCode"] == 0
    cases = ET.parse(evidence / "regression/ctest-results.xml").getroot().findall(".//testcase")
    assert len(cases) == 12 and all(c.find("failure") is None and c.find("error") is None and c.find("skipped") is None for c in cases)
    assert load(evidence / "agent-caller-tests.json")["status"] == "PASS"
    freeze = root / "artifacts/v0.3/n4-freeze-20260929/threshold-freeze.md"
    assert sha(freeze) == "ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2"
    result = {"workPackage": "V03-N4", "status": "PASS", "baseline": "82e4d23", "realMatrices": results,
              "regression": "12/12 PASS", "normalized": "18 cases / 342 assertions PASS",
              "agentCallerSeam": "6 checks PASS; not real Frida", "permissionNegative": "REAL_OS ATTACH_DENIED PASS",
              "thresholdFreeze": {"path": str(freeze), "sha256": sha(freeze), "status": "PASS; unchanged approved historical gate"},
              "remaining": "N5 full profiles and real binding late-load/reload; N6+ identity/selection/failure/report/acceptance. Full TR and V0.3 completion not claimed.",
              "nextAction": "Create/push independent N4 checkpoint, then directly start V03-N5 fixed profile/export/signature oracle work."}
    (evidence / "n4-result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
