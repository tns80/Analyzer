"""N3A own-worker transport/entry checks. Never accepts or attaches a target PID."""
import argparse
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
from pathlib import Path
import secrets
import struct
import subprocess
import threading
import _winapi

k = c.WinDLL("kernel32", use_last_error=True)


class Security(c.Structure):
    _fields_ = [("length", w.DWORD), ("descriptor", w.LPVOID), ("inherit", w.BOOL)]


class BasicLimit(c.Structure):
    _fields_ = [("processTime", c.c_longlong), ("jobTime", c.c_longlong), ("flags", w.DWORD),
                ("minWs", c.c_size_t), ("maxWs", c.c_size_t), ("active", w.DWORD),
                ("affinity", c.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD)]


class IoCounters(c.Structure):
    _fields_ = [(name, c.c_ulonglong) for name in ("readOps", "writeOps", "otherOps", "readBytes", "writeBytes", "otherBytes")]


class ExtendedLimit(c.Structure):
    _fields_ = [("basic", BasicLimit), ("io", IoCounters), ("processMemory", c.c_size_t),
                ("jobMemory", c.c_size_t), ("peakProcess", c.c_size_t), ("peakJob", c.c_size_t)]


def api(name, result, args):
    value = getattr(k, name)
    value.restype, value.argtypes = result, args
    return value


create_pipe = api("CreatePipe", w.BOOL, [c.POINTER(w.HANDLE), c.POINTER(w.HANDLE), c.POINTER(Security), w.DWORD])
create_job = api("CreateJobObjectW", w.HANDLE, [w.LPVOID, w.LPCWSTR])
set_job = api("SetInformationJobObject", w.BOOL, [w.HANDLE, c.c_int, w.LPVOID, w.DWORD])
assign_job = api("AssignProcessToJobObject", w.BOOL, [w.HANDLE, w.HANDLE])
in_job = api("IsProcessInJob", w.BOOL, [w.HANDLE, w.HANDLE, c.POINTER(w.BOOL)])
close = api("CloseHandle", w.BOOL, [w.HANDLE])
resume_thread = api("ResumeThread", w.DWORD, [w.HANDLE])
read = api("ReadFile", w.BOOL, [w.HANDLE, w.LPVOID, w.DWORD, c.POINTER(w.DWORD), w.LPVOID])
write = api("WriteFile", w.BOOL, [w.HANDLE, w.LPCVOID, w.DWORD, c.POINTER(w.DWORD), w.LPVOID])


def check(value):
    if not value:
        raise c.WinError(c.get_last_error())


def pipe():
    a, b = w.HANDLE(), w.HANDLE()
    security = Security(c.sizeof(Security), None, True)
    check(create_pipe(c.byref(a), c.byref(b), c.byref(security), 0))
    return a.value, b.value


def exact(handle, size):
    data = b""
    while len(data) < size:
        buffer = c.create_string_buffer(size - len(data))
        done = w.DWORD()
        check(read(handle, buffer, len(buffer), c.byref(done), None))
        if not done.value:
            raise RuntimeError("unexpected pipe EOF")
        data += buffer.raw[:done.value]
    return data


def send(handle, frame):
    payload = json.dumps(frame).encode() if isinstance(frame, dict) else frame
    data = struct.pack("<I", len(payload)) + payload
    while data:
        done = w.DWORD()
        check(write(handle, data, len(data), c.byref(done), None))
        if not done.value:
            raise RuntimeError("zero write")
        data = data[done.value:]


def receive(handle):
    size = struct.unpack("<I", exact(handle, 4))[0]
    if not 0 < size <= 1024 * 1024:
        raise RuntimeError("bad response size")
    return json.loads(exact(handle, size))


def run(binary, case, bringup=False):
    child_in, parent_out = pipe()
    parent_in, child_out = pipe()
    job = create_job(None, None)
    check(job)
    limits = ExtendedLimit()
    limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE; this worker only.
    check(set_job(job, 9, c.byref(limits), c.sizeof(limits)))
    nonce, session = secrets.token_hex(16), "n3a-policy-audit"
    startup = subprocess.STARTUPINFO()
    startup.lpAttributeList = {"handle_list": [child_in, child_out]}
    # Same atomic own-worker Job startup as the host. Preserve only this newly
    # created worker's thread handle before Popen closes its original handle.
    # No target process/thread is opened, suspended, resumed or placed in this Job.
    thread_handle=[];create_process=_winapi.CreateProcess
    def create_owned_worker(*args,**kwargs):
        result=create_process(*args,**kwargs)
        current=_winapi.GetCurrentProcess()
        try:thread_handle.append(_winapi.DuplicateHandle(current,result[1],current,0,False,2))
        except Exception:
            # Exact newly-created private worker only; do not leave an orphan suspended process.
            _winapi.TerminateProcess(result[0],5);_winapi.CloseHandle(result[1]);_winapi.CloseHandle(result[0]);raise
        return result
    try:
        _winapi.CreateProcess=create_owned_worker
        proc = subprocess.Popen([str(binary), str(child_in), str(child_out), session, nonce],
                                startupinfo=startup, close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW|0x4)
    finally:
        _winapi.CreateProcess=create_process
    close(child_in)
    close(child_out)
    timer = threading.Timer(5, lambda: proc.kill() if proc.poll() is None else None)
    timer.start()
    responses = []
    try:
        if case != "missing-job":
            check(assign_job(job, int(proc._handle)))
            belongs = w.BOOL()
            check(in_job(int(proc._handle), job, c.byref(belongs)))
            if not belongs.value:
                raise RuntimeError("worker not in the test-owned Job")
        previous_suspend_count=resume_thread(thread_handle[0]);check(previous_suspend_count==1)
        close(thread_handle.pop())
        def frame(opcode, seq, body=None):
            return {"protocolVersion": 1, "sessionId": session, "nonce": nonce,
                    "batchSequence": seq, "opcode": opcode, "body": body or {}}
        first = frame("describe", 1)
        expected = 6
        if case == "wrong-nonce":
            first["nonce"] = "0" * 32
        if case == "first-sequence-gap":
            first["batchSequence"] = 2
        if case == "unknown-opcode":
            first["opcode"] = "enable-inspector"
        if case == "duplicate-key":
            first = json.dumps(first).replace('"protocolVersion": 1', '"protocolVersion": 1, "protocolVersion": 1').encode()
        send(parent_out, first)
        if case in ("describe-stop", "duplicate-sequence", "start-unavailable"):
            response = receive(parent_in)
            responses.append(response)
            if response["body"].get("attachAvailable") is not bringup or response["body"]["version"] != "17.18.0":
                raise RuntimeError("invalid backend descriptor")
            if case == "duplicate-sequence":
                send(parent_out, frame("ack", 1, {"sequence": 1}))
            else:
                send(parent_out, frame("ack", 2, {"sequence": 1}))
                if case == "describe-stop":
                    send(parent_out, frame("stop", 3))
                    response = receive(parent_in)
                    if response["opcode"] != "sessionStopped":
                        raise RuntimeError("missing cleanup notice")
                    if bringup:
                        send(parent_out, frame("ack", 4, {"sequence": response["batchSequence"]}))
                    expected = 0
                else:
                    send(parent_out, frame("start", 3))
                    if bringup:
                        # No target identity is supplied: reject before Frida initialization.
                        expected = 6
                        response = None
                    else:
                        response = receive(parent_in)
                        if response["body"].get("code") != "BACKEND_UNAVAILABLE":
                            raise RuntimeError("N3A unexpectedly accepted start")
                        expected = 3
                if response is not None:
                    responses.append(response)
        elif case == "missing-job":
            # A surrounding external Job is not proof of host ownership. The
            # worker necessary check can pass there; do not invent this oracle.
            expected = 2
        code = proc.wait(timeout=4)
        if code != expected:
            raise RuntimeError(f"exit {code}, expected {expected}")
        return {"case": case, "status": "PASS", "exitCode": code, "responses": responses,
                "startup":{"createdSuspended":True,"resumePreviousCount":previous_suspend_count,"ownJobVerifiedBeforeResume":case!="missing-job" and bool(belongs.value),"killOnCloseConfigured":True,"inheritedHandleCount":2}}
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        timer.cancel()
        for handle in thread_handle:close(handle)
        close(parent_out)
        close(parent_in)
        close(job)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--bringup", action="store_true")
    args = parser.parse_args()
    cases = ["describe-stop", "wrong-nonce", "first-sequence-gap", "unknown-opcode",
             "duplicate-key", "duplicate-sequence", "start-unavailable"]
    results = []
    for case in cases:
        try:
            result = run(args.binary.resolve(), case, args.bringup)
            if args.bringup and case == "start-unavailable":
                result["case"] = "start-without-identity-rejected"
            results.append(result)
        except Exception as error:
            results.append({"case": case, "status": "FAIL", "error": str(error)})
    record = {"kind": "REAL_OS_OWN_WORKER_NO_TARGET", "binary": str(args.binary.resolve()),
              "sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(), "results": results,
              "limitations": "Not Frida attach, target safety, PB-003+, or full TR-035 acceptance."}
    args.output.write_text(json.dumps(record, indent=2) + "\n")
    for result in results:
        print(result["case"], result["status"], result.get("error", ""))
    raise SystemExit(0 if all(r["status"] == "PASS" for r in results) else 1)


if __name__ == "__main__":
    main()
