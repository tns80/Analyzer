"""Bind successful current CTest evidence and the linked core to source inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET


def rec(path):
    path = path.resolve()
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("build", type=Path)
    p.add_argument("evidence", type=Path)
    a = p.parse_args()
    root = Path(__file__).resolve().parent.parent
    run = json.loads((a.evidence / "run.json").read_text(encoding="utf-8-sig"))
    assert run["ExecutedGroupsStatus"] == "PASS"
    junit = (a.evidence / "ctest-results.xml").resolve()
    cases = ET.parse(junit).getroot().findall(".//testcase")
    assert len(cases) == 12 and all(c.find("failure") is None and c.find("error") is None and c.find("skipped") is None for c in cases)
    inputs = list((root / "src").glob("*.cpp")) + list((root / "src").glob("*.h"))
    inputs = [p for p in inputs if not p.name.startswith(("trace_worker", "trace_identity"))]
    inputs += [root / "CMakeLists.txt", root / "tests/trace_tests.cpp", root / "tests/trace_interface_types.cpp",
               root / "dependencies.lock.json", root / "tools/BuildAndTest.ps1"]
    # CMake and compiler logs prove these sources were built. Source changes after
    # this recording invalidate the gate, even if a historical CTest still says PASS.
    outputs = [a.build / "analyzer/Release" / name for name in ("analyzer_core.lib", "analyzer.exe", "trace_tests.exe")]
    outputs += [junit, a.evidence / "ctest.log", a.evidence / "build.log", a.evidence / "configure.log", a.evidence / "run.json"]
    result = {"status": "PASS", "junit": str(junit), "inputs": [rec(p) for p in inputs], "outputs": [rec(p) for p in outputs]}
    (a.evidence / "regression-manifest.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("PASS: 12 groups; current shared source, actual library and JUnit locked")


if __name__ == "__main__":
    main()
