"""Compile the internal bring-up driver against the explicitly supplied tested core."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("worker_build", type=Path)
    parser.add_argument("core", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    worker = json.loads(args.worker_build.read_text())
    pins = json.loads((root / "third_party/frida-policy/build-toolchain.json").read_text(encoding="utf-8-sig"))
    compiler = Path(pins["MsvcDirectory"]) / "bin/Hostx64/x64/cl.exe"
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    args.evidence.mkdir(parents=True, exist_ok=True)
    core = args.core.resolve()
    binary = output / "trace-bringup-host.exe"
    environment = dict(os.environ)
    environment.update({k: v for k, v in worker["environment"].items() if v is not None})
    source = root / "tests/trace_bringup_host.cpp"
    command = [str(compiler), "/nologo", "/std:c++20", "/O2", "/MD", "/EHsc", "/utf-8", "/W4",
               "/DNDEBUG", "/DUNICODE", "/D_UNICODE", "/DNOMINMAX", "/DWIN32_LEAN_AND_MEAN",
               "/I" + str(root / "src"), "/I" + str(root / "third_party"), str(source), str(core),
               "bcrypt.lib", "version.lib", "psapi.lib", "/Fe:" + str(binary), "/Fo:" + str(output / "trace_bringup_host.obj"),
               "/link", "/DYNAMICBASE", "/NXCOMPAT", "/MAP:" + str(output / "trace-bringup-host.map")]
    inputs = [source, core, compiler, Path(__file__), args.worker_build,
              root / "src/runtime.h", root / "src/process_identity.h", root / "src/trace_backend.h", root / "src/trace_model.h",
              root / "src/trace_aggregate.h", root / "src/trace_identity.h", root / "src/trace_worker_client.h",root / "src/trace_host_deadlines.h"]
    # Include the complete transitive local header closure, including barrier,
    # codec and failure helpers; no unrecorded test-driver build input.
    inputs = list(dict.fromkeys(inputs + sorted((root / "src").glob("*.h"))))
    record = {"command": command, "inputs": [{"path": str(p.resolve()), "sha256": sha(p)} for p in inputs],
              "environment": worker["environment"]}
    with (args.evidence / "host-build.log").open("wb") as log:
        result = subprocess.run(command, cwd=output, env=environment, stdout=log, stderr=subprocess.STDOUT)
    record["exitCode"] = result.returncode
    if not result.returncode:
        record["binary"] = {"path": str(binary), "sha256": sha(binary)}
    (args.evidence / "host-build.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps({"exitCode": result.returncode, "binary": str(binary)}))
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
