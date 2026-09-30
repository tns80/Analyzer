"""Pinned, static-CRT N5 owned fixture build; does not attach or load a target."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def rec(p):
    p = p.resolve()
    return {"path": str(p), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    args.build.mkdir(parents=True, exist_ok=False)
    args.evidence.mkdir(parents=True, exist_ok=False)
    pins = json.loads((root / "third_party/frida-policy/build-toolchain.json").read_text(encoding="utf-8-sig"))
    cmake = root / "tools/toolchain/cmake-4.4.3-windows-x86_64/bin/cmake.exe"
    sdk = Path(pins["SdkDirectory"]) / "Include" / pins["SdkVersion"]
    inputs = [root / "tests/trace_profile_fixture.cpp", root / "tests/profile-fixture-project/CMakeLists.txt", Path(__file__),
              sdk / "um/timezoneapi.h", sdk / "ucrt/time.h", root / "third_party/frida-policy/build-toolchain.json", cmake]
    result = {"status": "FAIL", "inputs": [rec(p) for p in inputs], "commands": [], "binaries": []}
    try:
        for name, arch in (("x64", "x64"), ("x86", "Win32")):
            out = args.build.resolve() / name
            commands = [[str(cmake), "-S", str(root / "tests/profile-fixture-project"), "-B", str(out),
                         "-G", "Visual Studio 17 2022", "-A", arch, "-T", "version=14.44.35207",
                         "-DCMAKE_SYSTEM_VERSION=10.0.26100.0"],
                        [str(cmake), "--build", str(out), "--config", "Release"]]
            for phase, command in zip(("configure", "build"), commands):
                with (args.evidence / f"{name}-{phase}.log").open("wb") as log:
                    run = subprocess.run(command, cwd=root, stdout=log, stderr=subprocess.STDOUT)
                result["commands"].append({"command": command, "exitCode": run.returncode})
                run.check_returncode()
            result["inputs"].append(rec(out / "CMakeCache.txt"))
            result["binaries"].append(rec(out / "Release/trace_fixture.exe"))
        result["status"] = "PASS"
    finally:
        (args.evidence / "fixture-build.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(result["status"])


if __name__ == "__main__":
    main()
