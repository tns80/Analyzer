"""Fixed no-target report tests; freeze source inputs before compilation."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
out = root / "artifacts/v0.3/n9-20261003" / sys.argv[1]
build = root / "build/v0.3/n9-20261003" / sys.argv[1]
out.mkdir(parents=True, exist_ok=False)
build.mkdir(parents=True, exist_ok=False)
manifest_path = root / "artifacts/v0.3/n8-20261001/worker-default-08/worker-build.json"
manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
compiler = Path(manifest["command"][0])
library = root / "build/v0.3-n5-20260930/analyzer/Release/analyzer_test_core.lib"

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

assert digest(library) == "c065c7be05c83795a46ee737cbfdb916d2c7baaae58f0ac621a9110fd41294c5"
sources = [root / x for x in (
    "tests/trace_report_tests.cpp", "src/trace_report_validation.cpp",
    "src/trace_report.cpp", "src/trace_report_validator.cpp")]
inputs = sources + [root / x for x in (
    "src/trace_report.h", "src/trace_report_validation.h", "tests/fake_trace_backend.h",
    "src/trace_failure_report.h", "src/trace_raw_bytes.h",
    "third_party/nlohmann/json.hpp", "third_party/doctest/doctest.h")]
inputs += [compiler, library, manifest_path, Path(__file__).resolve()]
frozen = [{"path": str(p), "sha256": digest(p)} for p in inputs]
binary = build / "trace-report-tests.exe"
command = [str(compiler), "/nologo", "/std:c++20", "/O2", "/MD", "/EHsc", "/utf-8", "/W4",
           "/DNOMINMAX", "/DWIN32_LEAN_AND_MEAN", "/DUNICODE", "/D_UNICODE", "/DANALYZER_TESTING",
           '/DANALYZER_N9_REPORT_EVIDENCE="' + (out / "producer").as_posix() + '"',
           "/I" + str(root / "src"), "/I" + str(root / "third_party"),
           "/I" + str(root / "tests")]
command += [str(p) for p in sources]
command += ["/Fe:" + str(binary), "/Fo:" + str(build) + "\\", "/link", str(library),
            "bcrypt.lib", "version.lib", "/DYNAMICBASE", "/NXCOMPAT"]
environment = dict(os.environ)
for key, value in manifest["environment"].items():
    if value is None:
        environment.pop(key, None)
    else:
        environment[key] = value
result = {"kind": "N9_REPORT_FOCUSED", "level": "TEST_SEAM_NO_TARGET", "targetAttach": "NOT_RUN",
          "status": "IN_PROGRESS", "inputs": frozen, "compileCommand": command,
          "environment": manifest["environment"]}

def save():
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

save()
with (out / "build.log").open("wb") as log:
    compiled = subprocess.run(command, cwd=build, env=environment, stdout=log, stderr=subprocess.STDOUT)
result["compileExitCode"] = compiled.returncode
if compiled.returncode:
    result["status"] = "COMPILE_FAIL"
    save()
    print(json.dumps({"status": result["status"], "evidence": str(out)}))
    sys.exit(compiled.returncode)
assert frozen == [{"path": str(p), "sha256": digest(p)} for p in inputs], "Source drift during build"
result["binary"] = {"path": str(binary), "sha256": digest(binary)}
with (out / "test.log").open("wb") as log:
    tested = subprocess.run([str(binary), "--no-colors", "--reporters=xml", "--no-path-filenames"],
                            cwd=root, stdout=log, stderr=subprocess.STDOUT,
                            creationflags=subprocess.DETACHED_PROCESS, timeout=60)
result["testExitCode"] = tested.returncode
result["status"] = "PASS" if tested.returncode == 0 else "FAIL"
save()
print(json.dumps({"status": result["status"], "evidence": str(out)}))
sys.exit(tested.returncode)
