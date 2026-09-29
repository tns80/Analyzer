"""Incremental N3B gate. Reuses N3A; no full build/license/file re-audit or attach."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=Path)
    parser.add_argument("worker_build", type=Path)
    parser.add_argument("host_build", type=Path)
    parser.add_argument("no_target", type=Path)
    parser.add_argument("--fixture-manifest", type=Path)
    parser.add_argument("--n4",action="store_true")
    parser.add_argument("--regression-manifest", type=Path, help="Actual current 12-group regression evidence for changed normalized core/CMake")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    evidence = args.evidence.resolve()
    inputs = {}
    def add(path):
        path = path.resolve()
        inputs[str(path)] = {"path": str(path), "sha256": sha(path), "bytes": path.stat().st_size}
    def verify(path, expected):
        if sha(path) != expected.lower():
            raise ValueError("hash mismatch: " + str(path))
        add(path)
    result = {"status": "FAIL", "realAttach": "NOT_RUN", "kind": "INCREMENTAL_PRE_ATTACH_GATE",
              "baseline": "fbf79079ebe9d99523989d0b3cfceefa85893aff", "checks": []}
    try:
        subprocess.run(["git", "merge-base", "--is-ancestor", result["baseline"], "HEAD"], cwd=root, check=True)
        worker, host = [json.loads(p.read_text()) for p in (args.worker_build, args.host_build)]
        for record in (worker, host):
            if record["exitCode"] != 0:
                raise ValueError("build was not successful")
            for item in record["inputs"] + [record["binary"]]:
                verify(Path(item["path"]), item["sha256"])
        result["checks"].append("current worker/host build input and output hashes")
        if "/DANALYZER_N3B_BRINGUP" not in worker["command"]:
            raise ValueError("not the fixed bring-up worker")
        old = json.loads((root / "artifacts/v0.3/n3a-20260928/validated-build-manifest.json").read_text())
        suffixes = ["src/devkit/frida-core.lib", "src/devkit/frida-core.h", "src/frida-helper.exe", "lib/agent/frida-agent.dll",
                    "compat/frida-helper.exe", "compat/frida-agent.dll"]
        reused = []
        for suffix in suffixes:
            matches = [r for r in old["records"] if r["path"].replace("\\", "/").endswith("policy-x64/" + suffix)]
            if len(matches) != 1:
                raise ValueError("missing unique reused N3A component: " + suffix)
            record = matches[0]
            verify(root / record["path"], record["sha256"])
            reused.append(record)
        result["reusedN3AComponents"] = reused
        result["checks"].append("six actually reused N3A devkit/helper/agent components unchanged")
        with (root / "artifacts/v0.3/n2-20260928-115320/n2-binaries.csv").open(encoding="utf-8-sig", newline="") as stream:
            for record in csv.DictReader(stream):
                if record["Path"].endswith("/trace_fixture.exe"):
                    verify(root / record["Path"], record["Sha256"])
        if args.fixture_manifest:
            fixtures = json.loads(args.fixture_manifest.read_text(encoding="utf-8-sig"))
            if fixtures["status"] != "PASS":
                raise ValueError("new fixture build incomplete")
            for item in fixtures["inputs"] + fixtures["binaries"]:
                verify(Path(item["path"]), item["sha256"])
            add(args.fixture_manifest)
        regression_paths = set()
        if args.regression_manifest:
            regression = json.loads(args.regression_manifest.read_text(encoding="utf-8"))
            if regression["status"] != "PASS":
                raise ValueError("current regression not PASS")
            for item in regression["inputs"] + regression["outputs"]:
                verify(Path(item["path"]), item["sha256"])
                regression_paths.add(Path(item["path"]).resolve())
            junit = Path(regression["junit"])
            if junit.resolve() not in regression_paths:
                raise ValueError("unlocked regression JUnit")
            cases = ET.parse(junit).getroot().findall(".//testcase")
            required = {"CORE-REGRESSION", "FILESYSTEM-INTEGRATION", "CLI-SCOPE-INTEGRATION", "PERFORMANCE-1",
                        "PERFORMANCE-2", "PERFORMANCE-3", "TRACE-INTERFACE-TYPES", "TRACE-NORMALIZED", "RUNTIME-UNIT",
                        "RUNTIME-INTEGRATION", "TRACE-FIXTURE-ORACLE", "REPORT-CONTRACTS"}
            if {c.attrib["name"] for c in cases} != required or len(cases) != 12 or any(
                    c.find("failure") is not None or c.find("error") is not None or c.find("skipped") is not None for c in cases):
                raise ValueError("incomplete or failing regression groups")
            linked_core = [r for r in host["inputs"] if Path(r["path"]).name == "analyzer_core.lib"]
            if len(linked_core) != 1 or Path(linked_core[0]["path"]).resolve() not in regression_paths:
                raise ValueError("host does not use regression core")
            for name in ("src/trace_aggregate.h", "src/trace_aggregate.cpp", "tests/trace_tests.cpp"):
                if (root / name).resolve() not in regression_paths:
                    raise ValueError("new normalized input outside regression manifest: " + name)
            add(args.regression_manifest)
            result["checks"].append("current normalized core and host library bound to 12/12 actual regression groups")
        # Shared changes require actual matching regression, not bypassing the historical guard.
        for path in ["src/runtime.cpp", "src/runtime.h", "src/process_identity.h", "src/trace_backend.h", "src/trace_backend.cpp", "src/trace_model.h", "src/trace_model.cpp", "CMakeLists.txt"]:
            data = subprocess.check_output(["git", "show", "41cf079:" + path], cwd=root)
            if (root / path).read_bytes() != data and (root / path).resolve() not in regression_paths:
                raise ValueError("N2 shared input changed; affected regression required: " + path)
            add(root / path)
        tests = json.loads(args.no_target.read_text())
        verify(Path(tests["binary"]), tests["sha256"])
        if tests["sha256"] != worker["binary"]["sha256"] or len(tests["results"]) != 7 or any(r["status"] != "PASS" for r in tests["results"]):
            raise ValueError("current no-target validation incomplete")
        result["checks"].append("seven current worker no-target tests PASS; shared inputs unchanged or covered by current regression")
        pins = json.loads((root / "third_party/frida-policy/build-toolchain.json").read_text(encoding="utf-8-sig"))
        dumpbin = Path(pins["MsvcDirectory"]) / "bin/Hostx64/x64/dumpbin.exe"
        forbidden = re.compile(r"\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b")
        for name, record in (("worker-current",worker),("host-current",host)):
            for mode in ("imports", "headers", "dependents"):
                data = subprocess.check_output([str(dumpbin), "/" + mode, record["binary"]["path"]])
                path = evidence / (name + "." + mode + ".txt")
                path.write_bytes(data); add(path)
                decoded = data.decode("utf-8", errors="replace")
                if mode == "imports" and forbidden.search(decoded):
                    raise ValueError("forbidden import requires reachable-path investigation")
                if mode == "headers" and "8664 machine (x64)" not in decoded:
                    raise ValueError("unexpected PE architecture")
        result["checks"].append("actual current PE architecture/import/dependency reports saved; forbidden imports absent")
        for path in [args.worker_build,args.host_build,args.no_target,Path(__file__),
                     root / "tests/trace_worker_policy.py",root / "tests/trace_bringup.py",
                     root / "tests/trace_denied_fixture.py",
                     evidence / "incremental-policy-audit.md"]:
            add(path)
        if args.fixture_manifest:
            add(root / "tests/trace_benchmark.py")
        if args.n4:
            for name in ("tests/trace_handshake_real.py","tests/trace_resources.py","tests/trace_resources_freeze.py","tests/trace_resource_rules.py","tests/trace_caller.cpp","tests/trace_handshake_tests.cpp"):
                add(root/name)
        if args.regression_manifest:
            for name in ("tests/trace_caller_matrix.py", "tests/trace_agent_caller_tests.cjs", "tests/trace_caller.def"):
                add(root/name)
        result["sourceAudit"] = str(evidence / "incremental-policy-audit.md")
        result["status"] = "PASS"
    except Exception as error:
        result["error"] = str(error)
    result["inputs"] = list(inputs.values())
    (evidence / "incremental-gate.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("inputs","reusedN3AComponents")},indent=2))
    raise SystemExit(0 if result["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
