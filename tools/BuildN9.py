"""Fresh fixed-toolchain N9 build, with pre/post source hashes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from ProvisionN9Fixtures import provision, run_root

root = Path(__file__).resolve().parents[1]
tag = sys.argv[1]
out = root / "artifacts/v0.3/n9-20261003" / tag
if len(sys.argv) == 4 and sys.argv[2] == '--run-root':
    build = run_root(sys.argv[3]) / tag
elif len(sys.argv) == 2:
    build = root / "build/v0.3/n9-20261003" / tag
else:
    raise SystemExit('Expected build tag [--run-root fresh fixed build root]')
fixtures_absent = {arch: not (build.parent / ('fixtures-' + arch)).exists() for arch in ('x64', 'x86')}
out.mkdir(parents=True, exist_ok=False)
build.mkdir(parents=True, exist_ok=False)
cmake = root / "tools/toolchain/cmake-4.4.3-windows-x86_64/bin/cmake.exe"
worker = root / "artifacts/v0.3/n8-20261001/worker-default-08/worker-build.json"
files = [root / "CMakeLists.txt", root / "dependencies.lock.json", Path(__file__).resolve(), worker]
for directory in ("src", "tests"):
    files += sorted(p for p in (root / directory).rglob("*") if p.is_file() and p.suffix in (".h", ".cpp", ".json", ".py"))
files += [root / "third_party/nlohmann/json.hpp", root / "third_party/doctest/doctest.h",
          root / "tools/GenerateRuntimeDiagnostics.py", root / "tools/trace_report_validate.cpp",
          root / "tools/BuildTraceSchema.py", root / "tools/ValidateV03Reports.ps1",
          root / "tools/ProvisionN9Fixtures.py", root / "tests/fixture-project/CMakeLists.txt",
          root / "tools/RunN9AdmissionFocused.py", root / "tools/RunN9Focused.py", root / "tools/RunN9Regressions.py", root / "tools/TestN9OfflineValidator.py",
          root / "tests/metadata.rc", root / "tests/fixed.rc", cmake]

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

inputs = [{"path": str(p), "sha256": digest(p)} for p in files]
commands = [[str(cmake), "-S", str(root), "-B", str(build), "-G", "Visual Studio 17 2022",
             "-A", "x64", "-T", "version=14.44.35207", "-DCMAKE_SYSTEM_VERSION=10.0.26100.0",
             "-DANALYZER_TRACE_WORKER_MANIFEST=" + str(worker),
             "-DPython3_EXECUTABLE=" + sys.executable,
             "-DANALYZER_EVIDENCE_DIR=" + (out / "regression").as_posix()],
            [str(cmake), "--build", str(build), "--config", "Release", "--parallel", "4"]]
result = {"kind": "N9_SOURCE_BUILD", "status": "IN_PROGRESS", "targetAttach": "NOT_RUN",
          "buildDirectory": str(build), "runRoot": str(build.parent), "fixturesAbsentBeforeWorkflow": fixtures_absent,
          "toolchain": "MSVC14.44.35207/SDK10.0.26100.0", "inputs": inputs, "commands": commands}

def save():
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

save()
try:
    fixtures = provision(build.parent, out / 'fixture-provision-proof-01')
    fixture_manifest = build.parent / 'fixture-provision-manifest.json'
    result['fixtureManifest'] = {'path': str(fixture_manifest), 'sha256': digest(fixture_manifest)}
    result['fixturePreflight'] = 'PASS'
    save()
except Exception as error:
    result['status'] = 'FAIL'
    result['classification'] = 'FIXTURE_PROVISIONING_FAILED'
    result['error'] = str(error)
    save()
    raise
for index, command in enumerate(commands):
    with (out / ("configure.log" if index == 0 else "build.log")).open("wb") as log:
        rc = subprocess.run(command, cwd=root, stdout=log, stderr=subprocess.STDOUT,
                            creationflags=subprocess.CREATE_NO_WINDOW).returncode
    result["configureExitCode" if index == 0 else "buildExitCode"] = rc
    if rc:
        result["status"] = "COMPILE_FAIL"
        save()
        print(json.dumps({"status": result["status"], "evidence": str(out)}))
        sys.exit(rc)
assert inputs == [{"path": str(p), "sha256": digest(p)} for p in files], "Source drift during build"
result["binaries"] = [{"path": str(p), "sha256": digest(p)} for p in sorted((build / "Release").glob("*.exe"))]
result["status"] = "PASS"
save()
print(json.dumps({"status": result["status"], "evidence": str(out)}))
