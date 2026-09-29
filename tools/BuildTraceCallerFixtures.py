"""Build only the owned N4 caller fixtures with the existing pinned MSVC/SDK."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def record(path):
    path = path.resolve()
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("build", type=Path)
    p.add_argument("evidence", type=Path)
    a = p.parse_args()
    root = Path(__file__).resolve().parent.parent
    cmake = root / "tools/toolchain/cmake-4.4.3-windows-x86_64/bin/cmake.exe"
    a.build.mkdir(parents=True, exist_ok=False)
    a.evidence.mkdir(parents=True, exist_ok=False)
    result = {"status": "FAIL", "commands": [], "inputs": [record(root / name) for name in (
        "tests/fixture-project/CMakeLists.txt", "tests/trace_fixture.cpp", "tests/trace_caller.cpp",
        "tests/trace_caller.def", "tools/BuildTraceCallerFixtures.py")], "binaries": []}
    try:
        for name, arch in (("x64", "x64"), ("x86", "Win32")):
            out = a.build.resolve() / name
            commands = [
                [str(cmake), "-S", str(root / "tests/fixture-project"), "-B", str(out), "-G", "Visual Studio 17 2022",
                 "-A", arch, "-T", "version=14.44.35207", "-DCMAKE_SYSTEM_VERSION=10.0.26100.0", "-DANALYZER_CALLER_FIXTURE=ON"],
                [str(cmake), "--build", str(out), "--config", "Release", "--target", "trace_fixture"]]
            for phase, command in zip(("configure", "build"), commands):
                with (a.evidence / f"{name}-{phase}.log").open("wb") as log:
                    completed = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, cwd=root)
                result["commands"].append({"command": command, "exitCode": completed.returncode})
                completed.check_returncode()
            result["inputs"].append(record(out / "CMakeCache.txt"))
            for binary in ("trace_fixture.exe", "trace_caller.dll", "caller_a.dll", "caller_b.dll"):
                result["binaries"].append(record(out / "Release" / binary))
        result["status"] = "PASS"
    finally:
        (a.evidence / "fixture-build.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(result["status"])


if __name__ == "__main__":
    main()
