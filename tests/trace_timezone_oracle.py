"""Independent owned-fixture oracle; never imports or executes Analyzer."""
import argparse
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import threading

# Deliberately independent of the agent/profile metadata.
WIN32 = ("GetTimeZoneInformation", "GetDynamicTimeZoneInformation", "GetTimeZoneInformationForYear", "GetLocalTime",
         "SystemTimeToTzSpecificLocalTime", "SystemTimeToTzSpecificLocalTimeEx", "TzSpecificLocalTimeToSystemTime",
         "TzSpecificLocalTimeToSystemTimeEx", "FileTimeToLocalFileTime")
UCRT = ("_localtime32", "_localtime32_s", "_localtime64", "_localtime64_s", "_mktime32", "_mktime64", "_tzset",
        "_get_timezone", "_get_daylight", "_get_dstbias")
POINTER = ("GetTimeZoneInformationForYear", "SystemTimeToTzSpecificLocalTime", "SystemTimeToTzSpecificLocalTimeEx",
           "TzSpecificLocalTimeToSystemTime", "TzSpecificLocalTimeToSystemTimeEx")

class Fixture:
    def __init__(self, binary, oracle):
        self.process = subprocess.Popen([str(binary), str(oracle)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True, encoding="utf-8")
        self.lines = queue.Queue()
        def read():
            for line in self.process.stdout:
                self.lines.put(json.loads(line))
            self.lines.put({"kind": "EOF"})
        threading.Thread(target=read, daemon=True).start()
    def next(self, timeout=10):
        value = self.lines.get(timeout=timeout)
        if value["kind"] in ("error", "EOF"):
            raise RuntimeError(value)
        return value
    def command(self, text):
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
    def finish(self):
        if self.process.poll() is None:
            self.command("q")
        return self.process.wait(timeout=10)  # No target kill on failure.

def main():
    p=argparse.ArgumentParser();p.add_argument("build",type=Path);p.add_argument("evidence",type=Path);a=p.parse_args()
    a.evidence.mkdir(parents=True,exist_ok=False)
    result={"kind":"INDEPENDENT_ORACLE_UNATTACHED", "status":"FAIL", "cases":[],"fixtures":[]}
    try:
        for arch,width in (("x64",8),("x86",4)):
            binary=a.build/f"timezone-{arch}/Release/trace_timezone_fixture.exe"
            result["fixtures"].append({"architecture":arch,"path":str(binary.resolve()),"sha256":hashlib.sha256(binary.read_bytes()).hexdigest()})
            f=Fixture(binary.resolve(), (a.evidence/f"{arch}-oracle.jsonl").resolve())
            try:
                ready=f.next();assert ready["kind"]=="ready" and ready["pointerWidth"]==width
                assert ready["time32Width"]==4 and ready["time64Width"]==8 and not ready["ucrtInitiallyLoaded"]
                result["fixtures"][-1]["ready"]=ready
                for api in WIN32+UCRT:
                    if api==UCRT[0]:
                        f.command("load");assert f.next()["kind"]=="loaded"
                    contexts=("null","explicit") if api in POINTER else ("null",)
                    for context in contexts:
                        for count,threads in ((1,1),(7,1),(5,4)):
                            f.command(f"call {api} {count} {threads} {context}")
                            calls=[]
                            while True:
                                row=f.next()
                                if row["kind"]=="complete":break
                                assert row["kind"]=="call" and row["api"]==api
                                if api in POINTER: assert row["return"]!=0, (api,context,row)
                                calls.append(row)
                            assert len(calls)==count*threads==row["actualCalls"]
                            tids={call["tid"] for call in calls};assert len(tids)==threads
                            assert all(sum(c["tid"]==tid for c in calls)==count for tid in tids)
                            result["cases"].append({"architecture":arch,"api":api,"context":context,"count":count,"threads":threads,
                                                    "actualCalls":len(calls),"tids":sorted(tids),"status":"PASS"})
                f.command("unload");unloaded=f.next();assert unloaded["kind"]=="unloaded" and not unloaded["ucrtStillLoaded"]
                f.command("load");assert f.next()["kind"]=="loaded"
                f.command("h");assert f.next()["kind"]=="heartbeat"
                f.command("q");assert f.next()=={"kind":"natural_exit","exitCode":0}
                assert f.process.wait(timeout=10)==0
                result["fixtures"][-1]["unloadReloadHeartbeatNaturalExit"]="PASS"
            finally:
                result["fixtures"][-1]["exitCode"]=f.finish()
        result["status"]="PASS"
    finally:
        (a.evidence/"result.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print(f'{result["status"]}: {len(result["cases"])} independent oracle cases')

if __name__=="__main__":main()
