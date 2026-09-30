"""Read-only PE/import and own-process mapping evidence; never attaches a target."""
import ctypes
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent / 'loader-diagnosis'
OUT.mkdir(exist_ok=False)
pins = json.loads((ROOT / 'third_party/frida-policy/build-toolchain.json').read_text())
dumpbin = Path(pins['MsvcDirectory']) / 'bin/Hostx64/x64/dumpbin.exe'
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
records = []
for arch, system, agent in [
    ('x64', Path('C:/Windows/System32'), ROOT / 'build/v0.3-n5-20260930/native/lib/agent/frida-agent.dll'),
    ('x86', Path('C:/Windows/SysWOW64'), ROOT / 'build/v0.3-n5-20260930/native/compat/frida-agent.dll'),
]:
    paths = [agent] + [system / name for name in ['SHLWAPI.dll','DNSAPI.dll','WS2_32.dll','USER32.dll','SHELL32.dll','ole32.dll','ucrtbase.dll']]
    for path in paths:
        text = subprocess.check_output([str(dumpbin), '/IMPORTS', str(path)], text=True, errors='replace')
        report = OUT / f'{arch}-{path.name.lower()}.imports.txt'
        report.write_text(text, encoding='utf-8')
        dependencies = sorted(set(re.findall(r'^\s+([a-zA-Z0-9_.-]+\.dll)\s*$', text, re.MULTILINE)), key=str.lower)
        records.append({'architecture':arch,'path':str(path),'sha256':sha(path),'imports':dependencies,
                        'crtImports':[d for d in dependencies if d.lower().startswith('api-ms-win-crt-') or d.lower()=='ucrtbase.dll'],
                        'report':str(report.relative_to(ROOT)),'reportSha256':sha(report)})
# Query only this audit process. No LoadLibrary and no target-memory/module API.
kernel = ctypes.WinDLL('kernel32', use_last_error=True)
kernel.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
kernel.GetModuleHandleW.restype = ctypes.c_void_p
kernel.GetModuleFileNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
kernel.GetModuleFileNameW.restype = ctypes.c_uint32
mappings = []
for contract in sorted({d for r in records if r['architecture']=='x64' for d in r['crtImports']}):
    handle = kernel.GetModuleHandleW(contract)
    buffer = ctypes.create_unicode_buffer(32768)
    length = kernel.GetModuleFileNameW(handle, buffer, len(buffer)) if handle else 0
    mappings.append({'contract':contract,'alreadyLoadedModule':buffer.value if length else None,
                     'kind':'OWN_AUDIT_PROCESS_QUERY_NOT_TARGET'})
result = {'kind':'READ_ONLY_BINARY_DEPENDENCY_DIAGNOSIS','targetAttach':False,
          'dumpbin':str(dumpbin),'dumpbinSha256':sha(dumpbin),'records':records,'x64OwnProcessMappings':mappings,
          'limit':'Static imports identify mandatory loader dependencies. Actual pre-bootstrap UCRT presence is separately proved by bootstrap-stage-x64; no x86 bootstrap diagnosis is claimed.'}
(OUT / 'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print('Recorded',len(records),'PE import reports; no attach or target changes')
