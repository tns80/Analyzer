"""REAL_OS N3B denial oracle, explicitly authorized 2026-09-29.

Set only a NEW owned fixture's initial process DACL at CreateProcessW. Never
change an existing process ACL/token, enable privileges, or kill the target.
The creator's full handle is retained only for the independent test oracle;
it is never inherited or supplied to the Observer, worker or Frida backend.
"""
import argparse
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import queue
import subprocess
import threading
import time
from trace_worker_policy import k, api, check, pipe, close, Security
from trace_bringup import line, pump, sha

a = c.WinDLL("advapi32", use_last_error=True)


def adv(name, result, args):
    fn = getattr(a, name)
    fn.restype, fn.argtypes = result, args
    return fn


class Startup(c.Structure):
    _fields_ = [("cb", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                ("x", w.DWORD), ("y", w.DWORD), ("xSize", w.DWORD), ("ySize", w.DWORD),
                ("xChars", w.DWORD), ("yChars", w.DWORD), ("fill", w.DWORD), ("flags", w.DWORD),
                ("show", w.WORD), ("reservedSize", w.WORD), ("reservedBytes", w.LPVOID),
                ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE)]


class StartupEx(c.Structure):
    _fields_ = [("startup", Startup), ("attributes", w.LPVOID)]


class ProcessInfo(c.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]


current_process = api("GetCurrentProcess", w.HANDLE, [])
open_token = adv("OpenProcessToken", w.BOOL, [w.HANDLE, w.DWORD, c.POINTER(w.HANDLE)])
token_info = adv("GetTokenInformation", w.BOOL, [w.HANDLE, c.c_int, w.LPVOID, w.DWORD, c.POINTER(w.DWORD)])
sid_string = adv("ConvertSidToStringSidW", w.BOOL, [w.LPVOID, c.POINTER(w.LPWSTR)])
sddl_to_sd = adv("ConvertStringSecurityDescriptorToSecurityDescriptorW", w.BOOL,
                 [w.LPCWSTR, w.DWORD, c.POINTER(w.LPVOID), c.POINTER(w.DWORD)])
sd_to_sddl = adv("ConvertSecurityDescriptorToStringSecurityDescriptorW", w.BOOL,
                 [w.LPVOID, w.DWORD, w.DWORD, c.POINTER(w.LPWSTR), c.POINTER(w.DWORD)])
get_security = adv("GetSecurityInfo", w.DWORD,
                   [w.HANDLE, c.c_int, w.DWORD, w.LPVOID, w.LPVOID, w.LPVOID, w.LPVOID, c.POINTER(w.LPVOID)])
local_free = api("LocalFree", w.LPVOID, [w.LPVOID])
set_handle = api("SetHandleInformation", w.BOOL, [w.HANDLE, w.DWORD, w.DWORD])
init_attributes = api("InitializeProcThreadAttributeList", w.BOOL, [w.LPVOID, w.DWORD, w.DWORD, c.POINTER(c.c_size_t)])
update_attribute = api("UpdateProcThreadAttribute", w.BOOL,
                       [w.LPVOID, w.DWORD, c.c_size_t, w.LPVOID, c.c_size_t, w.LPVOID, w.LPVOID])
delete_attributes = api("DeleteProcThreadAttributeList", None, [w.LPVOID])
create_process = api("CreateProcessW", w.BOOL,
                     [w.LPCWSTR, w.LPWSTR, c.POINTER(Security), w.LPVOID, w.BOOL, w.DWORD, w.LPVOID,
                      w.LPCWSTR, c.POINTER(StartupEx), c.POINTER(ProcessInfo)])
open_process = api("OpenProcess", w.HANDLE, [w.DWORD, w.BOOL, w.DWORD])
wait = api("WaitForSingleObject", w.DWORD, [w.HANDLE, w.DWORD])
exit_code = api("GetExitCodeProcess", w.BOOL, [w.HANDLE, c.POINTER(w.DWORD)])


def user_sid():
    token = w.HANDLE()
    check(open_token(current_process(), 8, c.byref(token)))  # TOKEN_QUERY only.
    try:
        size = w.DWORD()
        token_info(token, 1, None, 0, c.byref(size))
        buffer = c.create_string_buffer(size.value)
        check(token_info(token, 1, buffer, len(buffer), c.byref(size)))
        sid = c.cast(buffer, c.POINTER(w.LPVOID))[0]
        text = w.LPWSTR()
        check(sid_string(sid, c.byref(text)))
        try:
            return text.value
        finally:
            local_free(c.cast(text, w.LPVOID))
    finally:
        close(token)


def dacl(handle):
    descriptor = w.LPVOID()
    error = get_security(handle, 6, 4, None, None, None, None, c.byref(descriptor))  # SE_KERNEL_OBJECT, DACL.
    if error:
        raise c.WinError(error)
    text = w.LPWSTR()
    try:
        check(sd_to_sddl(descriptor, 1, 4, c.byref(text), None))
        return text.value
    finally:
        if text:
            local_free(c.cast(text, w.LPVOID))
        local_free(descriptor)


class Fixture:
    def __init__(self, binary):
        self.initial_sddl = "D:P(A;;0x00101000;;;" + user_sid() + ")"
        descriptor = w.LPVOID()
        check(sddl_to_sd(self.initial_sddl, 1, c.byref(descriptor), None))
        child_in, parent_out = pipe()
        parent_in, child_out = pipe()
        self.process = None
        attributes = None
        try:
            check(set_handle(parent_out, 1, 0))
            check(set_handle(parent_in, 1, 0))
            size = c.c_size_t()
            init_attributes(None, 1, 0, c.byref(size))
            attributes = c.create_string_buffer(size.value)
            check(init_attributes(attributes, 1, 0, c.byref(size)))
            handles = (w.HANDLE * 2)(child_in, child_out)
            check(update_attribute(attributes, 0, 0x20002, handles, c.sizeof(handles), None, None))
            startup = StartupEx()
            startup.startup.cb = c.sizeof(startup)
            startup.startup.flags = 0x100  # STARTF_USESTDHANDLES
            startup.startup.stdin, startup.startup.stdout, startup.startup.stderr = child_in, child_out, child_out
            startup.attributes = c.cast(attributes, w.LPVOID)
            security = Security(c.sizeof(Security), descriptor, False)
            info = ProcessInfo()
            command = c.create_unicode_buffer('"' + str(binary) + '"')
            check(create_process(str(binary), command, c.byref(security), None, True, 0x08000000 | 0x00080000,
                                 None, None, c.byref(startup), c.byref(info)))
            self.process, self.pid = info.process, info.pid
            close(info.thread)
            self.stdin = os.fdopen(msvcrt.open_osfhandle(parent_out, os.O_WRONLY), "w", encoding="utf-8", buffering=1)
            parent_out = None
            self.stdout = os.fdopen(msvcrt.open_osfhandle(parent_in, os.O_RDONLY), "r", encoding="utf-8")
            parent_in = None
        finally:
            if attributes is not None:
                delete_attributes(attributes)
            local_free(descriptor)
            for handle in (child_in, child_out, parent_out, parent_in):
                if handle:
                    close(handle)

    def poll(self):
        if wait(self.process, 0) == 0x102:
            return None
        code = w.DWORD()
        check(exit_code(self.process, c.byref(code)))
        return code.value

    def wait(self, timeout=5):
        if wait(self.process, int(timeout * 1000)) != 0:
            raise RuntimeError("fixture did not exit naturally")
        return self.poll()


def main():
    parser = argparse.ArgumentParser()
    for name in ("host", "worker", "fixture", "gate", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    host, worker, fixture = [p.resolve() for p in (args.host, args.worker, args.fixture)]
    gate = json.loads(args.gate.read_text())
    if gate["status"] != "PASS" or fixture.name != "trace_fixture.exe":
        raise ValueError("audited gate and owned fixture required")
    for record in gate["inputs"]:
        if sha(Path(record["path"])) != record["sha256"]:
            raise ValueError("gate input changed: " + record["path"])
    for p in (host, worker, fixture, Path(__file__).resolve()):
        if not any(Path(r["path"]) == p and r["sha256"] == sha(p) for r in gate["inputs"]):
            raise ValueError("unlocked denial-test input: " + str(p))
    args.output.mkdir(parents=True, exist_ok=False)
    result = {"status": "FAIL", "kind": "REAL_OS_OWN_FIXTURE_INITIAL_DACL_DENIAL", "authorization": "User explicitly approved new fixture initial query/synchronize DACL on 2026-09-29",
              "fixtureSha256": sha(fixture), "workerSha256": sha(worker), "hostSha256": sha(host), "gateSha256": sha(args.gate)}
    target = driver = None
    messages = queue.Queue()
    try:
        with (args.output / "fixture.jsonl").open("w", encoding="utf-8") as fixture_log, \
             (args.output / "host.stdout.log").open("w", encoding="utf-8") as host_out, \
             (args.output / "host.stderr.log").open("w", encoding="utf-8") as host_err:
            target = Fixture(fixture)
            threading.Thread(target=pump, args=(target.stdout, messages), daemon=True).start()
            ready = line(messages, fixture_log, 5)
            result["ready"] = ready
            if ready["pid"] != target.pid or ready["path"].lower() != str(fixture).lower():
                raise RuntimeError("fixture oracle identity mismatch")
            def command(value):
                target.stdin.write(value + "\n"); target.stdin.flush()
                return line(messages, fixture_log, 5)
            result["daclBefore"] = dacl(target.process)
            result["initialSddl"] = target.initial_sddl
            query_handle = open_process(0x101000, False, target.pid)
            check(query_handle); close(query_handle)
            # Read-only OS access check, no injection/memory operation. The actual
            # backend attempt below must independently fail; this is not its substitute.
            attempted_rights = 0x0002 | 0x0400 | 0x0008 | 0x0010 | 0x0020 | 0x0040
            unexpected = open_process(attempted_rights, False, target.pid)
            denied_error = c.get_last_error()
            if unexpected:
                close(unexpected)
                raise RuntimeError("fixture is not access-restricted in this token")
            if denied_error != 5:
                raise RuntimeError("access probe failed for another reason: " + str(denied_error))
            result["accessProbe"] = {"querySynchronize": "PASS", "backendRightsMask": attempted_rights, "nativeError": denied_error}
            result["heartbeatBefore"] = command("h")
            result["functionBefore"] = command("g")
            driver = subprocess.Popen([str(host), str(target.pid), str(fixture), str(worker), str(args.output.resolve() / "session")],
                                      stdout=host_out, stderr=host_err, creationflags=subprocess.CREATE_NO_WINDOW)
            result["hostExitCode"] = driver.wait(timeout=15)
            session = json.loads((args.output / "session/result.json").read_text())
            result["backendError"] = session.get("backendError")
            identity = session["identity"]
            if (result["hostExitCode"] != 1 or session.get("backendError", {}).get("code") != "ATTACH_DENIED" or
                session["backendError"]["stage"] != "attach" or session["modelEventCount"] != 0 or session["events"] or
                session["cleanup"]["cleanupStatus"] != "complete" or session["workerExitCode"] != 0 or
                not session["sameLeaseBeforeAttach"] or not session["sameLeaseAfterDetach"] or not session["targetAliveAfterDetach"] or
                identity["pid"] != ready["pid"] or identity["creationTimeTicks"] != ready["creationTimeTicks"] or
                identity["runtimeArchitecture"] != ready["architecture"]):
                raise RuntimeError("not an identity-verified real backend attach denial")
            frames = [json.loads(s)["frame"] for s in (args.output / "session/wire.jsonl").read_text().splitlines()]
            if sum(f["opcode"] == "attachAttemptStarted" for f in frames) != 1 or any(f["opcode"] in ("ready", "coverage", "eventBatch") for f in frames):
                raise RuntimeError("unexpected retry/registration/event after denial")
            result["daclAfter"] = dacl(target.process)
            if result["daclBefore"] != result["daclAfter"]:
                raise RuntimeError("target security descriptor changed")
            time.sleep(0.1)
            result["heartbeatAfter"] = command("h")
            result["functionAfter"] = command("g")
            if (result["heartbeatAfter"]["value"] <= result["heartbeatBefore"]["value"] or
                result["functionAfter"]["totalCalls"] != result["functionBefore"]["totalCalls"] + 1):
                raise RuntimeError("target stopped functioning after denied attempt")
            target.stdin.write("q\n"); target.stdin.flush()
            result["targetExitCode"] = target.wait()
            if result["targetExitCode"] != 0:
                raise RuntimeError("fixture did not exit naturally with zero")
            result["status"] = "PASS"
    except Exception as error:
        result["error"] = str(error)
    finally:
        if driver is not None and driver.poll() is None:
            driver.kill(); driver.wait(timeout=5)
            result["driverWatchdog"] = "triggered"
        if target is not None:
            if target.poll() is None:
                try:
                    target.stdin.write("q\n"); target.stdin.flush(); target.wait()
                except Exception as error:
                    result["cleanupError"] = str(error)
            result["finalTargetExitCode"] = target.poll()
            close(target.process)
        (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
