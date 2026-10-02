"""Held-handle no-attach runtime diagnostic runner; never rewrites old evidence."""
import argparse,ctypes,datetime,hashlib,json,os,re,subprocess,time
from ctypes import wintypes as w
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('binary',type=Path);p.add_argument('output',type=Path);p.add_argument('--runs',type=int,default=1);p.add_argument('--expected-hash');p.add_argument('--cwd',type=Path);p.add_argument('--creation',choices=['hidden','detached','inherit','new-console'],default='hidden');a=p.parse_args()
binary=a.binary.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
cwd=a.cwd.resolve() if a.cwd else binary.parent
digest=hashlib.sha256(binary.read_bytes()).hexdigest();assert not a.expected_hash or digest==a.expected_hash
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.GetProcessTimes.argtypes=[w.HANDLE]+[ctypes.POINTER(w.FILETIME)]*4;k.GetProcessTimes.restype=w.BOOL
k.QueryFullProcessImageNameW.argtypes=[w.HANDLE,w.DWORD,w.LPWSTR,ctypes.POINTER(w.DWORD)];k.QueryFullProcessImageNameW.restype=w.BOOL
k.IsWow64Process2.argtypes=[w.HANDLE,ctypes.POINTER(w.WORD),ctypes.POINTER(w.WORD)];k.IsWow64Process2.restype=w.BOOL
k.WaitForSingleObject.argtypes=[w.HANDLE,w.DWORD];k.WaitForSingleObject.restype=w.DWORD
k.GetExitCodeProcess.argtypes=[w.HANDLE,ctypes.POINTER(w.DWORD)];k.GetExitCodeProcess.restype=w.BOOL
records=[]
for n in range(a.runs):
 d=out/f'run-{n+1:02d}';d.mkdir();start=time.monotonic();r={'kind':'NO_ATTACH_RUNTIME_UNIT_DIAGNOSTIC','binaryPath':str(binary),'binarySHA256':digest,
  'command':[str(binary)],'cwd':str(cwd),'at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'testOrder':'unchanged default doctest source order','controllerPid':os.getpid(),
  'runnerSHA256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'creationMode':a.creation,'controllerParentPid':os.getppid(),'controllerCommand':__import__('sys').argv,'concurrentHelpers':'none launched by this runner; external activity uncontrolled','targetAttach':'NOT_RUN',
  'internalObserverJSON':'UNAVAILABLE_IN_UNINSTRUMENTED_BINARY','snapshotRetryDetails':'UNAVAILABLE_IN_UNINSTRUMENTED_BINARY'}
 process=None
 try:
  with (d/'stdout.log').open('wb') as stdout,(d/'stderr.log').open('wb') as stderr:
   flags={'hidden':subprocess.CREATE_NO_WINDOW,'detached':subprocess.DETACHED_PROCESS,'inherit':0,'new-console':subprocess.CREATE_NEW_CONSOLE}[a.creation]
   process=subprocess.Popen([str(binary)],stdout=stdout,stderr=stderr,cwd=cwd,creationflags=flags)
   handle=w.HANDLE(int(process._handle));r['pid']=process.pid;times=[w.FILETIME() for _ in range(4)]
   ok=bool(k.GetProcessTimes(handle,*[ctypes.byref(x) for x in times]));r['creationQuery']={'succeeded':ok,'error':None if ok else ctypes.get_last_error()}
   r['creationTimeTicks']=str((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime) if ok else None
   buf=ctypes.create_unicode_buffer(32768);length=w.DWORD(len(buf));ok=bool(k.QueryFullProcessImageNameW(handle,0,buf,ctypes.byref(length)))
   r['pathQuery']={'succeeded':ok,'error':None if ok else ctypes.get_last_error()};r['path']=buf.value if ok else None
   proc=w.WORD();native=w.WORD();ok=bool(k.IsWow64Process2(handle,ctypes.byref(proc),ctypes.byref(native)))
   r['architectureQuery']={'succeeded':ok,'error':None if ok else ctypes.get_last_error()};machine=proc.value or native.value
   r['runtimeArchitecture']={0x8664:'x64',0x14c:'x86',0xaa64:'arm64'}.get(machine,'unknown') if ok else 'unknown'
   r['exitCode']=process.wait(timeout=30);r['waitResult']=k.WaitForSingleObject(handle,0);code=w.DWORD()
   ok=bool(k.GetExitCodeProcess(handle,ctypes.byref(code)));r['exitQuery']={'succeeded':ok,'exitCode':code.value if ok else None,'error':None if ok else ctypes.get_last_error()}
  text=(d/'stdout.log').read_text(encoding='utf-8',errors='replace')
  r['failedCases']=re.findall(r'TEST CASE:\s*([^\r\n]+)',text);r['unexpectedPartial']='CHECK( "partial" == complete )' in text
  r['assertionResult']='PASS' if r['exitCode']==0 else 'FAIL'
  raw=binary.parent/f'runtime-diag-{process.pid}.jsonl'
  if raw.exists():
   data=raw.read_bytes();(d/'observer-raw.jsonl').write_bytes(data)
   rows=[json.loads(line) for line in data.decode('utf-8').splitlines()]
   for row in rows:
    row['binarySHA256']=digest;row['heldHandleIdentity']={k:r.get(k) for k in ['pid','path','creationTimeTicks','runtimeArchitecture']}
    row['heldHandleExit']={'waitResult':r['waitResult'],'exitQuery':r['exitQuery']}
    row['concurrentHelpers']=r['concurrentHelpers']
   (d/'observer-evidence.json').write_text(json.dumps(rows,indent=2)+'\n',encoding='utf-8')
   r['internalObserverJSON']='CAPTURED_BY_DISTINCT_TEST_ONLY_DIAGNOSTIC_BINARY';r['snapshotRetryDetails']='ACTUAL_API_RESULT_AND_RETRY_ENTRY_CAPTURED'
   r['observerRawSHA256']=hashlib.sha256(data).hexdigest();r['observerEvidencePath']=str(d/'observer-evidence.json')
 except Exception as e:r['runnerError']=repr(e);r['assertionResult']='UNKNOWN';r['waitTimedOut']=isinstance(e,subprocess.TimeoutExpired)
 finally:
  # Even a wait/assertion/persistence exception cannot erase held-handle exit
  # state or the raw Observer data already flushed by the test process.
  if process is not None:
   handle=w.HANDLE(int(process._handle));wait=k.WaitForSingleObject(handle,0);waitError=ctypes.get_last_error() if wait==0xffffffff else None
   code=w.DWORD();ok=bool(k.GetExitCodeProcess(handle,ctypes.byref(code)));exitError=None if ok else ctypes.get_last_error()
   r['finalOwnedProcessState']={'waitResult':wait,'waitError':waitError,'exitQuerySucceeded':ok,'exitCode':code.value if ok else None,'queryError':exitError,'stillActive':bool(ok and code.value==259)}
   raw=binary.parent/f'runtime-diag-{process.pid}.jsonl'
   if raw.exists() and not (d/'observer-raw.jsonl').exists():
    data=raw.read_bytes();(d/'observer-raw.jsonl').write_bytes(data);r['observerRawSHA256']=hashlib.sha256(data).hexdigest();r['rawObserverRetainedAfterFailure']=True
  r['elapsedMs']=round((time.monotonic()-start)*1000);(d/'result.json').write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8');records.append(r)
  (out/'result.json').write_text(json.dumps({'kind':'SAME_BINARY_ISOLATED_RUNTIME_REPLAY','historicalFailureRetained':True,'binarySHA256':digest,'runs':records,'targetAttach':'NOT_RUN'},indent=2)+'\n',encoding='utf-8')
  print(json.dumps({'run':n+1,'result':r['assertionResult'],'unexpectedPartial':r.get('unexpectedPartial'),'elapsedMs':r['elapsedMs']}),flush=True)
