"""Build/run the exact production identity-handshake predicate without Frida."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser=argparse.ArgumentParser()
    for name in ("worker_build","output","evidence"):
        parser.add_argument(name,type=Path)
    args=parser.parse_args()
    root=Path(__file__).resolve().parent.parent
    pins=json.loads((root/"third_party/frida-policy/build-toolchain.json").read_text(encoding="utf-8-sig"))
    worker=json.loads(args.worker_build.read_text())
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=True)
    args.evidence.mkdir(parents=True,exist_ok=True)
    compiler=Path(pins["MsvcDirectory"])/"bin/Hostx64/x64/cl.exe"
    binary=output/"trace-handshake-tests.exe"
    source=root/"tests/trace_handshake_tests.cpp"
    command=[str(compiler),"/nologo","/std:c++20","/O2","/MD","/EHsc","/utf-8","/W4","/DUNICODE","/D_UNICODE","/DNOMINMAX","/DWIN32_LEAN_AND_MEAN",
        "/I"+str(root/"src"),"/I"+str(root/"third_party"),str(source),"/Fe:"+str(binary),"/Fo:"+str(output/"handshake.obj")]
    environment=dict(os.environ);environment.update({k:v for k,v in worker["environment"].items() if v is not None})
    inputs=[source,root/"src/trace_identity_handshake.h",root/"src/trace_backend.h",root/"third_party/doctest/doctest.h",compiler,Path(__file__)]
    record={"kind":"TEST_SEAM_NO_FRIDA","command":command,"inputs":[{"path":str(p),"sha256":sha(p)} for p in inputs]}
    with (args.evidence/"build.log").open("wb") as log:
        built=subprocess.run(command,cwd=output,env=environment,stdout=log,stderr=subprocess.STDOUT)
    record["buildExitCode"]=built.returncode
    if built.returncode==0:
        record["binary"]={"path":str(binary),"sha256":sha(binary)}
        with (args.evidence/"tests.log").open("wb") as log:
            tested=subprocess.run([str(binary),"--reporters=junit","--out="+str((args.evidence/"tests.xml").resolve())],stdout=log,stderr=subprocess.STDOUT)
        record["testExitCode"]=tested.returncode
    record["status"]="PASS" if record.get("buildExitCode")==0 and record.get("testExitCode")==0 else "FAIL"
    (args.evidence/"result.json").write_text(json.dumps(record,indent=2)+"\n")
    print(record["status"])
    raise SystemExit(0 if record["status"]=="PASS" else 1)


if __name__=="__main__":
    main()
