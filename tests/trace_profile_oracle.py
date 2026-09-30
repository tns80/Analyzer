"""N5 uninstrumented real API oracle. No Frida/worker/attach in this driver."""
import argparse
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
from trace_bringup import line, pump, sha


def check_profile(rows):
    assert len(rows) == 24 and len({r["api"] for r in rows}) == 19
    assert all(r["directCalls"] == 1 and r["outcome"]["ok"] for r in rows)
    for api in ("GetTimeZoneInformationForYear", "SystemTimeToTzSpecificLocalTime", "SystemTimeToTzSpecificLocalTimeEx",
                "TzSpecificLocalTimeToSystemTime", "TzSpecificLocalTimeToSystemTimeEx"):
        default = next(r for r in rows if r["api"] == api and r["timezoneContext"] == "system_default_requested")
        explicit = next(r for r in rows if r["api"] == api and r["timezoneContext"] == "explicit_argument")
        assert default["outcome"] == explicit["outcome"], api
    for suffix in ("32", "64"):
        normal = next(r["outcome"]["value"] for r in rows if r["api"] == "_localtime" + suffix)
        secure = next(r["outcome"]["value"] for r in rows if r["api"] == "_localtime" + suffix + "_s")
        assert normal == secure


def main():
    parser = argparse.ArgumentParser()
    for name in ("fixture", "manifest", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    fixture = args.fixture.resolve()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    assert manifest["status"] == "PASS"
    for item in manifest["inputs"] + manifest["binaries"]:
        assert sha(Path(item["path"])) == item["sha256"]
    assert any(Path(r["path"]) == fixture for r in manifest["binaries"])
    args.output.mkdir(parents=True, exist_ok=False)
    result = {"status": "FAIL", "kind": "REAL_OS_UNINSTRUMENTED_PROFILE_ORACLE", "realAttach": "NOT_RUN",
              "fixture": str(fixture), "sha256": sha(fixture), "manifestSha256": sha(args.manifest)}
    target = None
    messages = queue.Queue()
    try:
        with (args.output / "fixture.jsonl").open("w", encoding="utf-8") as log, \
             (args.output / "stderr.log").open("w", encoding="utf-8") as error:
            target = subprocess.Popen([str(fixture)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=error,
                                      text=True, encoding="utf-8", creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=pump, args=(target.stdout, messages), daemon=True).start()
            ready = line(messages, log)
            result["ready"] = ready
            assert ready["kind"] == "ready" and ready["pid"] == target.pid and not ready["ucrtInitiallyLoaded"]
            assert len(ready["winExports"]) == 9
            def command(c):
                target.stdin.write(c + "\n");target.stdin.flush()
                return line(messages, log)
            before = command("h")
            result["profiles"] = []
            for generation in (0, 1):
                loaded = command("l")
                assert loaded["kind"] == "loaded" and len(loaded["exports"]) == 10
                profile = command("p")
                assert profile["kind"] == "profile"
                check_profile(profile["rows"])
                result["profiles"].append({"generation": generation, "exports": loaded["exports"], "rows": profile["rows"]})
                unloaded = command("u")
                assert unloaded["kind"] == "unloaded" and not unloaded["ucrtStillLoaded"]
            time.sleep(0.1)
            after = command("h")
            assert after["value"] > before["value"]
            result["heartbeatBefore"], result["heartbeatAfter"] = before, after
            target.stdin.write("q\n");target.stdin.flush()
            result["targetExitCode"] = target.wait(timeout=5)
            assert result["targetExitCode"] == 0
            result["status"] = "PASS"
    except Exception as error:
        result["error"] = repr(error)
    finally:
        if target is not None and target.poll() is None:
            try:
                target.stdin.write("q\n");target.stdin.flush();target.wait(timeout=5)
            except Exception as error:
                result["cleanupError"] = repr(error)
        if target is not None:
            result["finalTargetExitCode"] = target.poll()
        (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k not in ("profiles", "ready")}, indent=2))
    raise SystemExit(0 if result["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
