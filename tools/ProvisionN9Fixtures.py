"""Fixed existing static/version targets only; no binary search or fallback."""
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SEALED = '9320d99255e6bf50adf9aa4c968ccfb3f8c3fb01'
SOURCE_HASHES = {
    'tests/fixture-project/CMakeLists.txt': '67ba4e111f52253881ee9e9faf95d5837f5bc4a27d8f3d65c5b998d505a93a2d',
    'tests/native.cpp': '14b37cbbcb9a0595515c47ec479810fef1ad326e336c2c377a9acf1f2568f01f',
    'tests/metadata.rc': 'c88f83edea9343f5fb97fbbd6398251ab063f07436f8541300dba5e6ceeabdb7',
    'tests/fixed.rc': 'bcba9502ad5c7cf282e7dc1581a253bb06c8814e07966744ac73d8f9cf20bccb',
    'third_party/frida-policy/build-toolchain.json': '3cde69a0090b2aae3d5898d83925cc9e40fa4ae1062ece1a835dece256e00d02',
}
TARGETS = {'native_no_tz': None, 'native_tz': None, 'metadata': 'tests/metadata.rc', 'fixed_metadata': 'tests/fixed.rc'}
MACHINES = {'x64': 0x8664, 'x86': 0x14c}
ORACLES = {
    'metadata': {'fixedFileVersion': '1.2.3.4', 'fileVersionString': '9.8.7.6', 'productName': 'Analyzer controlled fixture', 'companyName': 'Local tests', 'languageCodePage': '040904b0'},
    'fixed_metadata': {'fixedFileVersion': '1.2.3.4', 'fileVersionString': None, 'productName': None, 'companyName': 'Control\tQuote"Slash\\', 'languageCodePage': '040904b0'},
}

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def write_new(path, value):
    with Path(path).open('x', encoding='utf-8') as file:
        file.write(json.dumps(value, indent=2) + '\n')

def run_root(path):
    path = Path(path).resolve()
    path.relative_to((ROOT / 'build/v0.3').resolve())
    return path

def source_provenance():
    rows = []
    for name, expected in SOURCE_HASHES.items():
        path = ROOT / name
        assert path.is_file() and digest(path) == expected, 'FIXTURE_PROVENANCE_BLOCKED: source drift ' + name
        frozen = subprocess.check_output(['git', 'show', SEALED + ':' + name], cwd=ROOT)
        assert hashlib.sha256(frozen).hexdigest() == expected, 'Sealed source mismatch'
        rows.append({'path': str(path), 'sha256': expected, 'sealedGitCommit': SEALED})
    return rows

def version_fields(path):
    # Windows version query only. Never LoadLibrary/execute the owned fixture.
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetSystemDirectoryW.argtypes = (wintypes.LPWSTR, wintypes.UINT)
    directory = ctypes.create_unicode_buffer(32768)
    assert kernel.GetSystemDirectoryW(directory, len(directory))
    api = ctypes.WinDLL(str(Path(directory.value) / 'version.dll'), use_last_error=True)
    api.GetFileVersionInfoSizeW.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD))
    api.GetFileVersionInfoSizeW.restype = wintypes.DWORD
    api.GetFileVersionInfoW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p)
    api.VerQueryValueW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT))
    ignored = wintypes.DWORD()
    size = api.GetFileVersionInfoSizeW(str(path), ctypes.byref(ignored))
    if not size:
        return None
    buffer = ctypes.create_string_buffer(size)
    assert api.GetFileVersionInfoW(str(path), 0, size, buffer), 'Version query failed'
    def query(key):
        pointer, length = ctypes.c_void_p(), wintypes.UINT()
        if not api.VerQueryValueW(buffer, key, ctypes.byref(pointer), ctypes.byref(length)):
            return None
        return pointer.value, length.value
    fixed = query('\\')
    assert fixed and fixed[1] >= 52
    words = (wintypes.DWORD * 13).from_address(fixed[0])
    assert words[0] == 0xfeef04bd
    def string(name):
        value = query('\\StringFileInfo\\040904b0\\' + name)
        return ctypes.wstring_at(value[0], value[1]).rstrip('\0') if value else None
    return {'fixedFileVersion': '.'.join(str(n) for n in (words[2] >> 16, words[2] & 65535, words[3] >> 16, words[3] & 65535)),
            'fileVersionString': string('FileVersion'), 'productName': string('ProductName'),
            'companyName': string('CompanyName'), 'languageCodePage': '040904b0'}

def pe_fields(path):
    data = Path(path).read_bytes()
    assert len(data) <= 4 * 1024 * 1024 and data[:2] == b'MZ', 'Invalid fixed fixture PE'
    pe = struct.unpack_from('<I', data, 60)[0]
    assert data[pe:pe+4] == b'PE\0\0'
    machine, count = struct.unpack_from('<HH', data, pe+4)
    optional = pe+24
    optional_size = struct.unpack_from('<H', data, pe+20)[0]
    magic = struct.unpack_from('<H', data, optional)[0]
    assert magic in (0x10b, 0x20b)
    sections = [struct.unpack_from('<IIII', data, optional+optional_size+i*40+8) for i in range(count)]
    def offset(rva):
        for virtual_size, va, raw_size, raw in sections:
            if va <= rva < va + max(virtual_size, raw_size):
                position = raw + rva - va
                assert position < len(data)
                return position
        raise AssertionError('Unmapped fixture RVA')
    def cstring(position):
        end = data.index(0, position, min(position+1024, len(data)))
        return data[position:end].decode('ascii')
    import_rva = struct.unpack_from('<I', data, optional+(112 if magic == 0x20b else 96)+8)[0]
    imports = []
    if import_rva:
        descriptor = offset(import_rva)
        for i in range(512):
            original, _, _, module, first = struct.unpack_from('<IIIII', data, descriptor+i*20)
            if not any((original, module, first)):
                break
            thunk = offset(original or first)
            width = 8 if magic == 0x20b else 4
            for n in range(16384):
                value = int.from_bytes(data[thunk+n*width:thunk+(n+1)*width], 'little')
                if not value:
                    break
                if not value & (1 << (width*8-1)):
                    imports.append({'module': cstring(offset(module)).lower(), 'name': cstring(offset(value)+2)})
    return {'machine': machine, 'optionalMagic': magic, 'normalImports': imports}

def toolchain():
    pins = json.loads((ROOT / 'third_party/frida-policy/build-toolchain.json').read_text())
    msvc, sdk = Path(pins['MsvcDirectory']), Path(pins['SdkDirectory'])
    gate = ROOT / 'artifacts/v0.3/n8-20261001/complete-gate-09/pre-attach-gate.json'
    recorded = json.loads(gate.read_text())
    assert recorded['status'] == 'PASS'
    approved = {Path(row['path']).resolve(): row['sha256'] for row in recorded['inputs']}
    tools = [msvc/'bin/Hostx64/x64/cl.exe', msvc/'bin/Hostx64/x86/cl.exe', msvc/'bin/Hostx64/x64/link.exe', sdk/'bin'/pins['SdkVersion']/'x64/rc.exe']
    for p in tools:
        assert p.resolve() in approved and digest(p) == approved[p.resolve()], 'Pinned toolchain drift'
    extra = [msvc/'bin/Hostx64/x86/link.exe', ROOT/'tools/toolchain/cmake-4.4.3-windows-x86_64/bin/cmake.exe',
             sdk/'Include'/pins['SdkVersion']/'um/windows.h', sdk/'Include'/pins['SdkVersion']/'um/winver.h']
    rows = [{'path': str(p), 'sha256': digest(p)} for p in tools+extra]
    assert version_fields(tools[0])['fixedFileVersion'] == '19.44.35229.0'
    assert version_fields(extra[0])['fixedFileVersion'] == '14.44.35229.0'
    cmake = extra[1]
    assert subprocess.check_output([str(cmake), '--version']).decode().splitlines()[0] == 'cmake version 4.4.3'
    return {'id': 'MSVC14.44.35207-SDK10.0.26100.0', 'version': 'MSVC19.44.35229.0', 'sdkVersion': pins['SdkVersion'],
            'files': rows, 'approvedEvidence': {'path': str(gate), 'sha256': digest(gate)}, 'cmake': str(cmake)}

def preflight(root, manifest):
    root = run_root(root)
    assert manifest['status'] == 'PASS' and manifest['runRoot'] == str(root), 'Provenance/run-root mismatch'
    assert manifest['sources'] == source_provenance(), 'Source provenance mismatch'
    assert manifest['toolchain'] == toolchain(), 'Toolchain provenance mismatch'
    expected = {(a, name + '.exe') for a in MACHINES for name in TARGETS}
    assert len(manifest['fixtures']) == len(expected)
    found = set()
    for row in manifest['fixtures']:
        arch, logical = row['architecture'], row['logicalName']
        assert (arch, logical) in expected and (arch, logical) not in found, 'Fixture set/uniqueness mismatch'
        found.add((arch, logical))
        path = root/('fixtures-'+arch)/'Release'/logical
        assert path.is_file() and row['destinationPath'] == str(path), 'Fixture layout missing/mismatch'
        assert row['sourceKind'] == 'fixed_source_rebuild' and row['sourcePath'] == str(ROOT/'tests/native.cpp') and row['sourceSha256'] == SOURCE_HASHES['tests/native.cpp'], 'Fixture provenance mismatch'
        assert row['configuration'] == 'Release' and row['toolchain'] == manifest['toolchain']['id'] and row['toolchainVersion'] == manifest['toolchain']['version']
        pe = pe_fields(path)
        assert pe['machine'] == MACHINES[arch] and row['peMachine'] == MACHINES[arch], 'Fixture architecture mismatch'
        assert digest(path) == row['binarySha256'] and pe == row['PE'], 'Fixture hash/PE mismatch'
        assert row['compileDefinitions'] == (['WITH_TIMEZONE'] if logical == 'native_tz.exe' else []), 'Compile definition mismatch'
        assert any(x['path'] == str(ROOT/'tests/native.cpp') and x['sha256'] == SOURCE_HASHES['tests/native.cpp'] for x in row['compileInputs'])
        for entry in row['compileInputs'] + row['resourceInputs'] + row['linkerInputs']:
            assert digest(entry['path']) == entry['sha256'], 'Compile/link/resource provenance drift'
        oracle = ORACLES.get(Path(logical).stem)
        assert row['versionResourceFields'] == version_fields(path) == oracle, 'Version resource mismatch'
        if logical == 'native_tz.exe':
            assert {'module': 'kernel32.dll', 'name': 'GetLocalTime'} in pe['normalImports'], 'Timezone fixture identity mismatch'
        if logical == 'native_no_tz.exe':
            assert not any(i['name'] == 'GetLocalTime' for i in pe['normalImports']), 'No-timezone fixture identity mismatch'
    assert found == expected
    return {'status': 'PASS', 'classification': 'REGRESSION_FIXTURE_PREFLIGHT', 'fixtures': len(found), 'runRoot': str(root)}

def provision(root, evidence):
    root, evidence = run_root(root), Path(evidence).resolve()
    evidence.mkdir(parents=True, exist_ok=False)
    manifest_path = root/'fixture-provision-manifest.json'
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text())
        check = preflight(root, manifest)
        write_new(evidence/'manifest.json', manifest)
        write_new(evidence/'preflight.json', check)
        (evidence/'preflight.log').write_text(json.dumps(check)+'\n', encoding='utf-8')
        write_new(evidence/'result.json', {**check, 'mode': 'REUSE_EXACT', 'manifestSHA256': digest(manifest_path)})
        return manifest
    assert not any((root/('fixtures-'+a)).exists() for a in MACHINES), 'FIXTURE_PROVISIONING_FAILED: unmanifested destination exists'
    sources, tools = source_provenance(), toolchain()
    root.mkdir(parents=True, exist_ok=True)
    manifest = {'kind': 'N9_FIXED_STATIC_VERSION_PROVISION', 'status': 'IN_PROGRESS', 'runRoot': str(root), 'sources': sources, 'toolchain': tools,
                'requiredTargets': list(TARGETS), 'configuration': 'Release', 'fixtures': [], 'commands': [], 'before': {a: False for a in MACHINES}}
    with (evidence/'build.log').open('xb') as log:
        for arch in MACHINES:
            directory = root/('fixtures-'+arch)
            commands = [[tools['cmake'], '-S', str(ROOT/'tests/fixture-project'), '-B', str(directory), '-G', 'Visual Studio 17 2022', '-A', 'x64' if arch == 'x64' else 'Win32', '-T', 'version=14.44.35207', '-DCMAKE_SYSTEM_VERSION=10.0.26100.0', '-DANALYZER_CALLER_FIXTURE=OFF', '-DANALYZER_TREE_FIXTURE=OFF'],
                        [tools['cmake'], '--build', str(directory), '--config', 'Release', '--target', *TARGETS, '--', '/v:detailed']]
            for command in commands:
                manifest['commands'].append(command)
                rc = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW).returncode
                if rc:
                    write_new(evidence/'result.json', {'status': 'FAIL', 'classification': 'FIXTURE_PROVISIONING_FAILED', 'command': command, 'exitCode': rc})
                    raise RuntimeError('Fixed fixture compile failed; log retained')
            for name, resource in TARGETS.items():
                binary = directory/'Release'/(name+'.exe')
                project = directory/(name+'.vcxproj')
                document = ET.parse(project)
                namespace = {'m': 'http://schemas.microsoft.com/developer/msbuild/2003'}
                definitions = [node.text for node in document.findall('.//m:ItemDefinitionGroup/m:ClCompile/m:PreprocessorDefinitions', namespace)]
                assert any('WITH_TIMEZONE' in value for value in definitions) == (name == 'native_tz'), 'Actual project definition mismatch'
                command_inputs = [project]
                tlog = directory/(name+'.dir')/'Release'/(name+'.tlog')
                for filename in ('CL.command.1.tlog', 'link.command.1.tlog'):
                    assert (tlog/filename).is_file(), 'Missing actual compiler/linker input record'
                    command_inputs.append(tlog/filename)
                if resource:
                    assert (tlog/'rc.command.1.tlog').is_file()
                    command_inputs.append(tlog/'rc.command.1.tlog')
                hashed = lambda paths: [{'path': str(p), 'sha256': digest(p)} for p in paths]
                manifest['fixtures'].append({'logicalName': name+'.exe', 'sourceKind': 'fixed_source_rebuild', 'sourcePath': str(ROOT/'tests/native.cpp'), 'sourceSha256': SOURCE_HASHES['tests/native.cpp'], 'architecture': arch,
                    'toolchain': tools['id'], 'toolchainVersion': tools['version'], 'configuration': 'Release', 'compileDefinitions': ['WITH_TIMEZONE'] if name == 'native_tz' else [],
                    'actualProjectCompileDefinitions': definitions,
                    'compileInputs': hashed([ROOT/'tests/native.cpp', ROOT/'tests/fixture-project/CMakeLists.txt', *command_inputs]),
                    'resourceInputs': hashed([ROOT/resource]) if resource else [], 'linkerInputs': hashed([directory/(name+'.dir')/'Release'/'native.obj'] + ([directory/(name+'.dir')/'Release'/('metadata.res' if name == 'metadata' else 'fixed.res')] if resource else [])),
                    'binarySha256': digest(binary), 'peMachine': pe_fields(binary)['machine'], 'PE': pe_fields(binary), 'versionResourceFields': version_fields(binary), 'destinationPath': str(binary),
                    'approvedSourceEvidence': {'gitCommit': SEALED, 'historicalManifest': 'artifacts/v0.3/n4-completion-20260930/regression/fixture-manifest.csv', 'historicalManifestSHA256': digest(ROOT/'artifacts/v0.3/n4-completion-20260930/regression/fixture-manifest.csv')}})
    assert sources == source_provenance() and tools == toolchain(), 'Source/toolchain drift during rebuild'
    manifest['status'] = 'PASS'
    check = preflight(root, manifest)
    write_new(manifest_path, manifest)
    write_new(evidence/'manifest.json', manifest)
    write_new(evidence/'preflight.json', check)
    (evidence/'preflight.log').write_text(json.dumps(check)+'\n', encoding='utf-8')
    write_new(evidence/'hashes.json', [{'logicalName': x['logicalName'], 'architecture': x['architecture'], 'sha256': x['binarySha256']} for x in manifest['fixtures']])
    write_new(evidence/'result.json', {**check, 'mode': 'FRESH_FIXED_SOURCE_REBUILD', 'manifestSHA256': digest(manifest_path), 'targetAttach': 'NOT_RUN'})
    return manifest

if __name__ == '__main__':
    try:
        provision(sys.argv[1], sys.argv[2])
        print('Fixed fixture provisioning/preflight PASS')
    except Exception as error:
        print(json.dumps({'status': 'FAIL', 'classification': 'FIXTURE_PROVISIONING_FAILED', 'error': str(error)}))
        raise
