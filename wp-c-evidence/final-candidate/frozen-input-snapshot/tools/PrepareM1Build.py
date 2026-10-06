import pathlib,json,hashlib,sys
root=pathlib.Path(sys.argv[1]);out=pathlib.Path(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
dep=json.loads((root/'wp-b-evidence/candidate0/detours-source.json').read_text())
for e in dep['vendoredFiles']:
 assert hashlib.sha256((root/'third_party/detours'/e['path']).read_bytes()).hexdigest()==e['sha256']
lib=root/'build/detours-official/lib.X64/detours.lib'
paths=[root/'CMakeLists.txt',*sorted((root/'src').rglob('*')),*sorted((root/'cmake').rglob('*')),root/'tests/m1_oracle_fixture.cpp',root/'tests/m1_component_tests.cpp',root/'tools/PrepareM1Build.py',root/'tools/SealM1Dll.py',root/'tools/RunM1Candidate.py',root/'tools/RunM1Candidate1.py',root/'tools/CheckM1EarlyFailure.py',root/'tests/m1_prelaunch_tests.cpp',root/'third_party/nlohmann/json.hpp',root/'third_party/doctest/doctest.h',lib]
paths.extend([root/'tests/wp_c_profile_tests.cpp',root/'tools/RunWPCandidate.py'])
paths.extend(root/'third_party/detours'/e['path'] for e in dep['vendoredFiles'])
entries=[{'path':p.relative_to(root).as_posix(),'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}for p in sorted(set(paths))if p.is_file()]
descriptor={'profile':'v04-win32-tz-1','apiIds':[0,1,2,3],'inputs':entries,'configuration':'Release Windows x64 MSVC; DLL MT; host MD; official detours MT Od; no ANALYZER_TESTING; durations frozen by contract'}
identity=hashlib.sha256(json.dumps(descriptor,sort_keys=True,separators=(',',':')).encode()).hexdigest()
descriptor['buildId']=identity
(out/'m1-source-build.json').write_text(json.dumps(descriptor,indent=2)+'\n')
(out/'m1_build_identity.h').write_text('#pragma once\n#define M1_BUILD_ID "'+identity+'"\n')
print(identity)
