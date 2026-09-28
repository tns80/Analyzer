"""Validate N3A's actual fixed input/output closure, without target operations.

This complements reachable-policy-audit.md; it does not infer call reachability
from strings/imports and does not independently grant PB-002 PASS.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import platform
import re
import struct
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    source, build, evidence = args.source.resolve(), args.build.resolve(), args.evidence.resolve()
    policy_dir = root / "third_party/frida-policy"
    records = []
    def record(path, kind):
        require(path.is_file(), f"Missing {path}")
        row = {"path": str(path.relative_to(root)) if path.is_relative_to(root) else str(path),
               "kind": kind, "bytes": path.stat().st_size, "sha256": digest(path)}
        records.append(row)
        return row
    def git(folder, *arguments):
        return subprocess.check_output(["git", "-C", str(folder), *arguments]).decode().strip()
    policy = read_json(policy_dir / "policy-patch.json")
    releng = read_json(policy_dir / "releng-patch.json")
    require(git(source, "rev-parse", "HEAD") == policy["upstreamCommit"], "Wrong core revision")
    require(git(source / "releng", "rev-parse", "HEAD") == releng["commit"], "Wrong releng revision")
    require(git(source / "subprojects/frida-gum", "rev-parse", "HEAD") ==
            "22e077120358a49b26e32110a6e2b8e80f1ed7f1", "Wrong Gum revision")
    require(not git(source / "subprojects/frida-gum", "status", "--porcelain"), "Unexpected Gum changes")
    for folder, manifest, patch in [(source, policy, "analyzer-observe-only-1.patch"),
                                     (source / "releng", releng, "releng-build.patch")]:
        names = [entry["path"] for entry in manifest["files"]]
        for entry in manifest["files"]:
            path = folder / entry["path"]
            require(digest(path) == entry["patchedSha256"], f"Patched file mismatch {path}")
            record(path, "patched-source")
        current = subprocess.check_output(["git", "-C", str(folder), "diff", "--binary", "--", *names])
        require(hashlib.sha256(current).hexdigest() == manifest["patchSha256"], "Working diff/patch differs")
        require(digest(policy_dir / patch) == manifest["patchSha256"], "Saved patch differs")
        allowed = set(names) | ({"releng"} if folder == source else set())
        changed = set(git(folder, "diff", "--name-only").splitlines())
        require(changed == allowed, f"Unexplained tracked edits: {changed ^ allowed}")
        record(policy_dir / patch, "patch")
    submodules = git(source, "submodule", "status", "--recursive")
    lock = read_json(evidence / "source-lock.json")
    require([s.strip() for s in submodules.splitlines()] == [s.strip() for s in lock["Submodules"]], "Submodule lock differs")
    for bundle in read_json(evidence / "bundle-lock.json"):
        path = Path(bundle["Path"])
        require(digest(path) == bundle["Sha256"], f"Bundle mismatch: {path}")
        record(path, "fixed-sdk-or-toolchain-archive")
    for architecture, directory in [("x64", build), ("x86", build / "compat/arch-support.bundle.p/x86")]:
        options_file = directory / "meson-info/intro-buildoptions.json"
        options = {x["name"]: x["value"] for x in read_json(options_file)}
        for name in ["server", "gadget", "portal", "inject", "socket_backend", "droidy_backend",
                     "fruity_backend", "simmy_backend", "barebone_backend", "compiler_backend",
                     "frida-gum:v8", "frida-gum:database"]:
            require(options[name] == "disabled", f"Unexpected {architecture} option: {name}")
        require(options["frida_version"] == "17.18.0" and options["b_vscrt"] == "mt", "Version/runtime mismatch")
        for relative in ["meson-info/intro-buildoptions.json", "meson-info/intro-compilers.json", "compile_commands.json", ".ninja_log", "meson-logs/meson-log.txt"]:
            path = directory / relative
            record(path, architecture + "-build-input-or-log")
            # Preserve facts outside the ignored build tree, without regenerating it.
            (evidence / (architecture + "-" + Path(relative).name)).write_bytes(path.read_bytes())
    with (evidence / "compiler-input-hashes.csv").open(encoding="utf-8-sig", newline="") as file:
        for entry in csv.DictReader(file):
            path = Path(entry["Path"])
            require(digest(path) == entry["Sha256"], f"Compiler changed: {path}")
            record(path, "toolchain")
    worker = read_json(evidence / "worker-build.json")
    require(worker["exitCode"] == 0, "Worker build failed")
    for entry in worker["inputs"]:
        require(digest(Path(entry["path"])) == entry["sha256"], "Worker build input drift")
    components = [("x64-helper", build / "src/frida-helper.exe", 0x8664),
                  ("x64-agent", build / "lib/agent/frida-agent.dll", 0x8664),
                  ("x86-helper", build / "compat/frida-helper.exe", 0x14c),
                  ("x86-agent", build / "compat/frida-agent.dll", 0x14c),
                  ("x64-worker", Path(worker["binary"]["path"]), 0x8664)]
    for label, path, machine in components:
        data = path.read_bytes()
        require(data[:2] == b"MZ", "Missing DOS header")
        pe = struct.unpack_from("<I", data, 60)[0]
        require(data[pe:pe + 4] == b"PE\0\0", "Missing PE header")
        require(struct.unpack_from("<H", data, pe + 4)[0] == machine, f"Wrong architecture {label}")
        record(path, label)
    for arch, original_helper, original_agent in [("x86_64", build / "src/frida-helper.exe", build / "lib/agent/frida-agent.dll"),
                                                 ("x86", build / "compat/frida-helper.exe", build / "compat/frida-agent.dll")]:
        for embedded, original in [
            (build / f"src/frida-data-helper-process.vapi.p/frida-helper-{arch}.exe", original_helper),
            (build / f"src/frida-data-agent-blob.obj.p/frida-agent-{arch}.dll", original_agent)]:
            require(digest(embedded) == digest(original), f"Embedded asset mismatch {embedded}")
            record(embedded, "embedded-asset-copy")
        for name in ("dbghelp", "symsrv"):
            original = source / f"subprojects/frida-gum/ext/{name}/{arch}/{name}.dll"
            embedded = build / f"src/frida-data-agent-blob.obj.p/{name}-{arch}.dll"
            require(digest(original) == digest(embedded), "Embedded Microsoft binary altered")
            record(embedded, "embedded-Microsoft-dependency")
    for relative in ["src/libfrida-core.a", "src/api/libfrida-core-1.0.a", "src/devkit/frida-core.lib", "src/devkit/frida-core.h"]:
        record(build / relative, "core-backend-component")
    for filename in ("helper-rejected-entry-results.json", "worker-policy-results.json"):
        result = read_json(evidence / filename)
        cases = result if isinstance(result, list) else result["results"]
        require(cases and all(c.get("Status", c.get("status")) == "PASS" for c in cases), f"Unpassed tests {filename}")
        if filename.startswith("worker"):
            require(result["sha256"] == digest(Path(worker["binary"]["path"])), "Tests refer to other worker")
        record(evidence / filename, "executed-no-target-focused-tests")
    license_manifest = read_json(policy_dir / "dependency-license-manifest.json")
    for dependency in license_manifest["dependencies"]:
        for notice in dependency["noticeFiles"]:
            path = policy_dir / "notices" / dependency["name"] / notice["path"]
            require(digest(path) == notice["sha256"], "Notice drift")
    for path in sorted(policy_dir.rglob("*")):
        if path.is_file():
            record(path, "policy-or-license-input")
    for filename in ["PrepareFridaPolicy.py", "PrepareFridaReleng.py", "ConfigureFridaPolicy.ps1", "BuildFridaWorker.py", "AuditFridaPolicy.py", "VerifyFridaBundles.py", "CollectFridaNotices.py", "WriteFridaLicenseManifest.py"]:
        record(root / "tools" / filename, "rebuild-or-audit-tool")
    record(root / "src/trace_worker.cpp", "worker-source")
    record(root / "tests/trace_worker_policy.py", "executed-worker-test-driver")
    extracted = read_json(evidence / "extracted-bundle-validation.json")
    require(len(extracted) == 3 and all(item["status"] == "PASS" for item in extracted), "Extracted dependency check incomplete")
    record(evidence / "extracted-bundle-validation.json", "extracted-dependency-check")
    for path in sorted(evidence.glob("*.imports.txt")):
        text = path.read_text(encoding="utf-8-sig")
        require(not re.search(r"\b(?:ShellExecute[AW]?|AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?)\b", text), f"Sensitive import requires review: {path}")
        record(path, "PE-import-audit")
    output = {"validation": "PASS", "platform": platform.platform(), "records": records,
              "sourceCommit": policy["upstreamCommit"], "submodules": submodules.splitlines(),
              "scope": "Locked-input, component architecture, embedded-copy, hash, notice and executed test evidence validation. Combine with manual reachability audit; not PB-002 by itself.",
              "reproducibility": "Fixed source and build input recipe; byte-identical rebuild not asserted (no repeat full build)."}
    (evidence / "validated-build-manifest.json").write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"PASS: {len(records)} input/output evidence records validated; no target operation")


if __name__ == "__main__":
    main()
