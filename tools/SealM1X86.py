import hashlib, pathlib, sys

out_header = pathlib.Path(sys.argv[1])
x86_dir = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else None
out_header.parent.mkdir(parents=True, exist_ok=True)

dll = x86_dir / 'analyzer-m1-instrumentation-x86.dll' if x86_dir else None
inj = x86_dir / 'analyzer-m1-injector-x86.exe' if x86_dir else None

if dll and inj and dll.is_file() and inj.is_file():
    dll_bytes = dll.read_bytes()
    inj_bytes = inj.read_bytes()
    dll_sha = hashlib.sha256(dll_bytes).hexdigest()
    inj_sha = hashlib.sha256(inj_bytes).hexdigest()
    content = (
        '#pragma once\n'
        '#define M1_X86_AVAILABLE 1\n'
        f'#define M1_X86_DLL_SHA256 "{dll_sha}"\n'
        f'#define M1_X86_DLL_BYTES {len(dll_bytes)}ULL\n'
        f'#define M1_X86_INJECTOR_SHA256 "{inj_sha}"\n'
        f'#define M1_X86_INJECTOR_BYTES {len(inj_bytes)}ULL\n'
    )
else:
    content = (
        '#pragma once\n'
        '#define M1_X86_AVAILABLE 0\n'
        '#define M1_X86_DLL_SHA256 ""\n'
        '#define M1_X86_DLL_BYTES 0ULL\n'
        '#define M1_X86_INJECTOR_SHA256 ""\n'
        '#define M1_X86_INJECTOR_BYTES 0ULL\n'
    )
out_header.write_text(content, encoding='utf-8')
