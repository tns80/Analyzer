"""TEST_ONLY Observer persistence; default src/runtime.cpp remains byte-unchanged."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('output',type=Path);p.add_argument('evidence',type=Path);a=p.parse_args()
root=Path(__file__).resolve().parent.parent;build=a.output.resolve();out=a.evidence.resolve();build.mkdir(parents=True,exist_ok=False);out.mkdir(parents=True,exist_ok=False)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
native=root/'artifacts/v0.3/n8-20261001/worker-default-07/worker-build.json';m=json.loads(native.read_text());env=dict(os.environ);env.update({k:v for k,v in m['environment'].items() if v is not None})
source=root/'src/runtime.cpp';original=source.read_bytes();anchor=b' for(unsigned attempt=0;attempt<3;++attempt){'
assert original.count(anchor)==1
generated=original.replace(anchor,anchor+b'\n  runtime_unit_diag::retry(p.pid,index,attempt);')
prefix='''#include "runtime_unit_diagnostics.h"
#define CreateToolhelp32Snapshot runtime_unit_diag::createSnapshot
#define Process32FirstW runtime_unit_diag::processFirst
#define Process32NextW runtime_unit_diag::processNext
#define Module32FirstW runtime_unit_diag::moduleFirst
#define Module32NextW runtime_unit_diag::moduleNext
'''.encode()
impl=build/'runtime_diagnostic_impl.cpp';impl.write_bytes(prefix+generated)
binary=build/'runtime-unit-diagnostic.exe';core=root/'build/v0.3-n5-20260930/analyzer/Release/analyzer_test_core.lib'
cmd=[m['command'][0],'/nologo','/std:c++20','/O2','/MD','/EHsc','/utf-8','/W4','/permissive-','/Zc:__cplusplus','/DNDEBUG','/DUNICODE','/D_UNICODE','/DNOMINMAX','/DWIN32_LEAN_AND_MEAN','/DANALYZER_TESTING',
 '/DANALYZER_SOURCE_DIR=L"'+root.as_posix()+'"','/I'+str(root/'src'),'/I'+str(root/'tests'),'/I'+str(root/'third_party'),str(root/'tests/runtime_unit_diagnostic_main.cpp'),str(impl),'/Fe:'+str(binary),'/Fo:'+str(build)+'\\','/link',str(core),'bcrypt.lib','version.lib','psapi.lib','/DYNAMICBASE','/NXCOMPAT']
with (out/'build.log').open('wb') as log:code=subprocess.run(cmd,cwd=build,env=env,stdout=log,stderr=subprocess.STDOUT).returncode
inputs=[source,impl,root/'tests/runtime_tests.cpp',root/'tests/runtime_unit_diagnostics.h',root/'tests/runtime_unit_diagnostic_main.cpp',core,native,Path(__file__),root/'src/runtime.h',root/'src/process_identity.h',root/'third_party/doctest/doctest.h',root/'third_party/nlohmann/json.hpp',Path(cmd[0])]
assert source.read_bytes()==original
r={'kind':'TEST_ONLY_RUNTIME_DIAGNOSTIC_BUILD','exitCode':code,'command':cmd,'runtimeSourceUnchanged':True,'instrumentation':'five actual Win32 calls forwarded once with exact GetLastError restoration; retry-entry note; result persistence; source/test assertions unchanged','inputs':[{'path':str(p),'sha256':sha(p)} for p in inputs]}
if code==0:r['binary']={'path':str(binary),'sha256':sha(binary)}
(out/'build-manifest.json').write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8');print(json.dumps({'exitCode':code,'binary':str(binary)}));raise SystemExit(code)
