"""Build the N3A worker with the already-configured source-built static core.

Consumes the local, trusted Frida build environment; never configures/builds
Frida or runs the resulting worker. Writes compiler log and exact input hashes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pickle
import subprocess
import sys


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--bringup-output", type=Path, help="Separate N3B build directory; fixed embedded GetLocalTime agent")
    parser.add_argument("--handshake-fault", choices=("nonce","ticks","path","arch"), help="Internal compiled N4 negative-test seam; not a runtime script option")
    parser.add_argument("--minimal-smoke",action="store_true",help="Internal compiled GetLocalTime-only smoke build, never a runtime profile selection")
    parser.add_argument("--lifecycle-fixture",action="store_true",help="Isolated TEST_ONLY fixed owned-DLL descriptor; no runtime DLL/API/address input")
    parser.add_argument("--child-denial",action="store_true",help="Isolated N7 TEST_ONLY compiled denial of second frozen queue target")
    parser.add_argument("--internal-progress",action="store_true",help="Isolated N7 diagnostic own-file sink; no runtime input and never acceptance by itself")
    args = parser.parse_args()
    if args.internal_progress and (not args.bringup_output or args.handshake_fault or args.minimal_smoke or args.lifecycle_fixture or args.child_denial):
        raise ValueError("INTERNAL diagnostic must be isolated fixed tz-core-1 without other seams")
    if args.child_denial and (not args.bringup_output or args.handshake_fault or args.minimal_smoke or args.lifecycle_fixture):
        raise ValueError("child denial requires a separate fixed-profile build with no other seams")
    if args.handshake_fault and not args.bringup_output:
        raise ValueError("handshake fault is only an isolated bring-up test build")
    if args.minimal_smoke and not args.bringup_output:
        raise ValueError("minimal smoke requires an isolated fixed-agent build")
    if args.lifecycle_fixture and (not args.bringup_output or args.minimal_smoke or args.handshake_fault):
        raise ValueError("lifecycle fixture requires an isolated build without other seams")
    root = Path(__file__).resolve().parent.parent
    source, build = args.source.resolve(), args.build.resolve()
    pins = json.loads((root / "third_party/frida-policy/build-toolchain.json").read_text(encoding="utf-8-sig"))
    os.environ.update(ANALYZER_VS_DIR=pins["VisualStudio"], ANALYZER_MSVC_DIR=pins["MsvcDirectory"],
                      ANALYZER_SDK_DIR=pins["SdkDirectory"], ANALYZER_SDK_VERSION=pins["SdkVersion"])
    sys.path.insert(0, str(source))
    from releng import env  # Classes needed by the trusted local frida-env.dat.
    state = pickle.loads((build / "frida-env.dat").read_bytes())
    machine = state["host"] or state["build"]
    base = dict(os.environ)
    base["PATH"] = os.pathsep.join([str(Path(pins["Python"]).parent), os.environ["SystemRoot"] + "/System32"])
    environment = machine.make_merged_environment(base)
    output = args.bringup_output.resolve() if args.bringup_output else build / "analyzer-worker"
    if args.bringup_output and (output == build / "analyzer-worker" or output == build):
        raise ValueError("N3B must not replace N3A historical outputs")
    output.mkdir(parents=True, exist_ok=True)
    compiler = Path(pins["MsvcDirectory"]) / "bin/Hostx64/x64/cl.exe"
    devkit = build / "src/devkit"
    json_header = root / "third_party/nlohmann/json.hpp"
    if sha(json_header) != "aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63":
        raise ValueError("Existing JSON lock mismatch")
    header = (devkit / "frida-core.h").read_text(encoding="utf-8")
    if "void frida_init (void);" not in header or "frida_version_string (void);" not in header:
        raise ValueError("Incomplete generated devkit header")
    binary = output / "analyzer-trace-worker.exe"
    command = [str(compiler), "/nologo", "/std:c++20", "/O2", "/MT", "/EHsc", "/utf-8", "/W4",
               "/DUNICODE", "/D_UNICODE", "/I" + str(root / "third_party"), "/I" + str(devkit),
               str(root / "src/trace_worker.cpp"), "/Fe:" + str(binary), "/Fo:" + str(output / "trace_worker.obj"),
               "/link", "/LIBPATH:" + str(devkit), "/DYNAMICBASE", "/NXCOMPAT",
               "/MAP:" + str(output / "analyzer-trace-worker.map")]
    inputs = [root / "src/trace_worker.cpp", root / "src/trace_wire.h", Path(__file__), compiler, json_header,
              devkit / "frida-core.h", devkit / "frida-core.lib", build / "frida-env.dat"]
    if args.bringup_output:
        agent = root / "src/trace_agent_bringup.js"
        inputs.append(root / "src/trace_worker_group.h")
        inputs.append(root / "src/trace_worker_schedule.h")
        inputs.append(root / "src/trace_internal_progress.h")
        inputs.append(root / "src/trace_internal_progress_file.h")
        embedded = output / "trace_agent_embedded.h"
        profile = root / "src/trace_timezone_profile.js"
        script = profile.read_text(encoding="utf-8") + "\n" + agent.read_text(encoding="utf-8")
        if args.lifecycle_fixture:
            descriptor = root / "tests/trace_lifecycle_profile.js"
            script = descriptor.read_text(encoding="utf-8") + "\n" + script
            inputs.append(descriptor)
        if args.handshake_fault:
            faults={"nonce":"identity.nonce = '00000000000000000000000000000000';",
                    "ticks":"identity.creationTimeTicks = uint64(identity.creationTimeTicks).add(1).toString();",
                    "path":"identity.path = identity.path + '.identity-mismatch';",
                    "arch":"identity.architecture = identity.architecture === 'x64' ? 'x86' : 'x64';"}
            marker="send({kind: 'identity', identity});"
            if script.count(marker)!=1:
                raise ValueError("fixed handshake seam marker changed")
            script=script.replace(marker,"// Explicit compiled TEST_SEAM: " + args.handshake_fault + "\n" + faults[args.handshake_fault] + "\n" + marker)
        compiled_script=output / "trace_agent_compiled.js"
        compiled_script.write_text(script,encoding="utf-8",newline="\n")
        if ')AGENT"' in script:
            raise ValueError("agent raw literal delimiter collision")
        # MSVC limits an individual string literal; adjacent chunks preserve exact script bytes.
        literals = '\n'.join('R"AGENT(' + script[n:n+4000] + ')AGENT"' for n in range(0,len(script),4000))
        embedded.write_text('#pragma once\ninline constexpr const char* fixedAgentSource =\n' + literals +
                            ';\ninline constexpr const char* fixedAgentHash = "' + sha(compiled_script) + '";\n' +
                            'inline constexpr const char* fixedAgentVariant = "' +
                            ('N5_TEST_ONLY_LIFECYCLE' if args.lifecycle_fixture else 'TZ_CORE_1_MINIMAL_SMOKE' if args.minimal_smoke else 'TZ_CORE_1') + '";\n', encoding="utf-8")
        command[1:1] = ["/DANALYZER_N3B_BRINGUP", "/I" + str(output)]
        if args.minimal_smoke:command.insert(1,"/DANALYZER_TRACE_MINIMAL_SMOKE")
        if args.child_denial:command.insert(1,"/DANALYZER_N7_TEST_ONLY_CHILD_DENIAL")
        if args.internal_progress:command.insert(1,"/DANALYZER_N7_INTERNAL_PROGRESS")
        inputs += [agent, profile, compiled_script,root / "src/trace_worker_bringup.h", embedded,
                   root / "src/trace_identity_handshake.h",root / "src/trace_backend.h",
                   root / "third_party/frida-policy/build-toolchain.json"]
    record = {"nativeVariant":"N7_INTERNAL_DIAGNOSTIC" if args.internal_progress else "DEFAULT_OR_EXISTING_FIXED_TEST_VARIANT","command": command, "inputs": [{"path": str(p), "sha256": sha(p)} for p in inputs],
              "environment": {k: environment.get(k) for k in ("PATH", "INCLUDE", "LIB", "LIBPATH")}}
    args.evidence.mkdir(parents=True, exist_ok=True)
    with (args.evidence / "worker-build.log").open("wb") as log:
        result = subprocess.run(command, cwd=output, env=environment, stdout=log, stderr=subprocess.STDOUT)
    record["exitCode"] = result.returncode
    if result.returncode == 0:
        record["binary"] = {"path": str(binary), "sha256": sha(binary)}
    (args.evidence / "worker-build.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps({"exitCode": result.returncode, "output": str(binary)}))
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
