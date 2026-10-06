import pathlib,sys,hashlib,json
dll=pathlib.Path(sys.argv[1]);out=pathlib.Path(sys.argv[2]);out.parent.mkdir(parents=True,exist_ok=True)
h=hashlib.sha256(dll.read_bytes()).hexdigest()
out.write_text('#pragma once\n#define M1_DLL_SHA256 "'+h+'"\n#define M1_DLL_BYTES '+str(dll.stat().st_size)+'ULL\n')
(out.parent/'m1-dll.json').write_text(json.dumps({'path':str(dll),'sha256':h,'bytes':dll.stat().st_size},indent=2)+'\n')
