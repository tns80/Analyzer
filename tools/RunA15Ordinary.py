"""External audit capture only: clean-package production CLI, one ordinary target, no GO/DONE protocol."""
import pathlib,json,hashlib,subprocess,ctypes,threading,sys
from ctypes import wintypes as W
sys.stdout.reconfigure(encoding='utf-8')
r=pathlib.Path(__file__).resolve().parent.parent;q=r/'wp-d-evidence/resume2';case=q/'A15'
J=lambda p:json.loads(p.read_text(encoding='utf-8-sig'));H=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
selection=J(case/'SELECTION.json');packageRecord=J(q/'FINAL_PACKAGE_RECORD.json');pkg=pathlib.Path(J(q/'A14/RESULT.json')['unpackRoot']);target=pathlib.Path(selection['target']);assert not(q/'STOP.json').exists();assert not(case/'STARTED.json').exists()
for e in packageRecord['allPackageFiles']:assert H(pkg/e['path'])==e['sha256']
assert H(target)==selection['sha256'];an=pkg/'analyzer.exe';reportPath=case/'report.json';cmd=[str(an),'run','--exe',str(target),'--end-target','--duration-ms','3000','--max-events','1024','--json','--verbose','--output',str(reportPath),'--','-n','3','127.0.0.1']
k=ctypes.WinDLL('kernel32',use_last_error=True);adv=ctypes.WinDLL('advapi32',use_last_error=True)
k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
k.GetProcessTimes.argtypes=[W.HANDLE,*([ctypes.POINTER(W.FILETIME)]*4)];k.GetProcessTimes.restype=W.BOOL
k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.WaitForSingleObject.restype=W.DWORD
k.GetExitCodeProcess.argtypes=[W.HANDLE,ctypes.POINTER(W.DWORD)];k.GetExitCodeProcess.restype=W.BOOL
k.CloseHandle.argtypes=[W.HANDLE];k.CloseHandle.restype=W.BOOL
k.GetProcessInformation.argtypes=[W.HANDLE,ctypes.c_int,W.LPVOID,W.DWORD];k.GetProcessInformation.restype=W.BOOL
k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,ctypes.POINTER(W.DWORD)];k.QueryFullProcessImageNameW.restype=W.BOOL
k.IsWow64Process2.argtypes=[W.HANDLE,ctypes.POINTER(W.WORD),ctypes.POINTER(W.WORD)];k.IsWow64Process2.restype=W.BOOL
k.GetCurrentProcess.restype=W.HANDLE;k.LocalFree.argtypes=[W.LPVOID];k.LocalFree.restype=W.LPVOID
adv.OpenProcessToken.argtypes=[W.HANDLE,W.DWORD,ctypes.POINTER(W.HANDLE)];adv.OpenProcessToken.restype=W.BOOL
adv.GetTokenInformation.argtypes=[W.HANDLE,ctypes.c_int,W.LPVOID,W.DWORD,ctypes.POINTER(W.DWORD)];adv.GetTokenInformation.restype=W.BOOL
adv.ConvertSidToStringSidW.argtypes=[W.LPVOID,ctypes.POINTER(W.LPWSTR)];adv.ConvertSidToStringSidW.restype=W.BOOL
def creation(h):
 c,x,a,b=W.FILETIME(),W.FILETIME(),W.FILETIME(),W.FILETIME();assert k.GetProcessTimes(h,ctypes.byref(c),ctypes.byref(x),ctypes.byref(a),ctypes.byref(b));return str((c.dwHighDateTime<<32)|c.dwLowDateTime)
def sid(h):
 token=W.HANDLE();assert adv.OpenProcessToken(h,8,ctypes.byref(token));needed=W.DWORD();adv.GetTokenInformation(token,1,None,0,ctypes.byref(needed));assert 0<needed.value<65536;buffer=ctypes.create_string_buffer(needed.value);assert adv.GetTokenInformation(token,1,buffer,needed.value,ctypes.byref(needed));address=ctypes.cast(buffer,ctypes.POINTER(W.LPVOID))[0];text=W.LPWSTR();assert adv.ConvertSidToStringSidW(address,ctypes.byref(text));value=text.value;k.LocalFree(ctypes.cast(text,W.LPVOID));k.CloseHandle(token);return value
parentSid=sid(k.GetCurrentProcess());phases=[];stderr=[];stdout=[];errors=[];owned={}
(case/'STARTED.json').write_text(json.dumps({'formal':True,'argv':cmd,'cwd':str(pkg),'environment':'inherited unchanged','shell':False,'targetSha256':H(target),'packageManifestSha256':packageRecord['manifest']['sha256'],'ZIPSha256':packageRecord['ZIP']['sha256'],'candidateId':packageRecord['candidateId'],'fixtureHandshake':False,'acceptanceAnalyzerBinary':False,'launchesAllowed':1,'retryAllowed':False},indent=2)+'\n',encoding='utf-8')
proc=subprocess.Popen(cmd,cwd=pkg,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
def readerr():
 try:
  total=0
  for raw in iter(proc.stderr.readline,b''):
   total+=len(raw);assert total<=65536;stderr.append(raw);v=json.loads(raw.decode('utf-8'));phases.append(v)
   if v.get('phase')=='launch'and v.get('pid'):
    h=k.OpenProcess(0x100000|0x1000,False,v['pid']);assert h;owned.update(handle=h,pid=v['pid'],creation=creation(h));assert owned['creation']==v['creationTimeTicks'];level=W.DWORD();assert k.GetProcessInformation(h,7,ctypes.byref(level),ctypes.sizeof(level));owned['protectionLevel']=level.value;assert level.value==0xfffffffe
    buf=ctypes.create_unicode_buffer(32768);n=W.DWORD(32768);assert k.QueryFullProcessImageNameW(h,0,buf,ctypes.byref(n));owned['imagePath']=buf.value;assert buf.value.casefold()==str(target).casefold();pm,nm=W.WORD(),W.WORD();assert k.IsWow64Process2(h,ctypes.byref(pm),ctypes.byref(nm));assert pm.value==0 and nm.value==34404;owned['architecture']='x64';owned['userSid']=sid(h);assert owned['userSid']==parentSid
 except Exception as ex:errors.append(repr(ex))
def readout():
 try:
  total=0
  while True:
   raw=proc.stdout.read(65536)
   if not raw:break
   total+=len(raw);assert total<=32*1024*1024;stdout.append(raw)
 except Exception as ex:errors.append(repr(ex))
threads=[threading.Thread(target=readerr,daemon=True),threading.Thread(target=readout,daemon=True)]
for t in threads:t.start()
result={'item':'A15','result':'FAIL','target':selection,'command':cmd,'candidateId':packageRecord['candidateId']}
try:
 proc.wait(timeout=25)
 for t in threads:t.join(timeout=2)
 assert all(not t.is_alive()for t in threads)and not errors,errors
 assert proc.returncode==0,('Analyzer exit',proc.returncode)
 report=J(reportPath);assert json.loads(b''.join(stdout).decode('utf-8'))==report,'stdout not single report JSON'
 b=report['behavioralObservation'];process=b['process'];w=b['window'];loss=b['loss'];facts={f['id']:f for f in report['evidence']}
 assert report['schemaRevision']==6 and report['analysis']['status']=='complete'and b['status']=='complete'
 assert owned['architecture']=='x64'and owned['protectionLevel']==0xfffffffe and owned['userSid']==parentSid
 assert process['pid']==owned['pid']and process['creationTimeTicks']==owned['creation']and process['architecture']=='x64'and process['applicationSha256']==selection['sha256']
 assert process['processId']=='p:'+str(process['pid'])+':'+process['creationTimeTicks'];assert process['processEvidenceId']in facts
 assert w['ready']and w['gate']=='closed'and w['openedQpc']is not None and w['closedQpc']is not None and w['inflight']==0 and w['quiescence']==w['drain']=='confirmed'and w['counterConsistency']and w['integrity']=='complete'
 assert loss['droppedKnown']==0 and loss['lossUnknown']is False and loss['produced']==loss['consumed']==loss['retained']==len(b['events'])
 assert b['cleanup']=={'status':'confirmed','targetExited':True,'resourcesReleased':True}
 assert b['profile']=={'id':'v04-win32-tz-1','apis':['GetLocalTime','GetTimeZoneInformation','GetDynamicTimeZoneInformation','SystemTimeToTzSpecificLocalTime']}
 assert b['backend']['provider']=='detours'and b['backend']['buildId']=='b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6'and b['backend']['dllSha256']==H(pkg/'analyzer-m1-instrumentation.dll')and b['backend']['commit']=='e4bfd6b03e50de46b47abfbd1e46b384f0c5f833'
 launch=next(x for x in phases if x['phase']=='launch');assert launch['result']and launch['suspended']and launch['retainedIndependentHandles']and launch['requests']==1 and launch['helperRejected']==0
 resumed=next(x for x in phases if x['phase']=='resumed');assert resumed['previousSuspendCount']==1 and resumed['payloadCopied']
 ready=next(x for x in phases if x['phase']=='ready');assert ready['session']==b['session']and ready['creationTimeTicks']==owned['creation']
 assert report['runtimeObservation']['status']=='complete'and len(report['runtimeObservation']['processes'])==1
 mods=report['runtimeObservation']['modules'];dllMods=[m for m in mods if m['name'].lower()=='analyzer-m1-instrumentation.dll'];assert len(dllMods)==1 and dllMods[0]['pathReliable']and dllMods[0]['path'].casefold()==str(pkg/'analyzer-m1-instrumentation.dll').casefold()
 assert all(not any(x in m['path'].casefold()for x in ['\\build\\','\\wp-d-evidence\\','\\wp-c-evidence\\'])for m in mods)
 for e in b['events']:
  assert e['evidenceId']in facts and e['processEvidenceId']==process['processEvidenceId']and e['processId']==process['processId']and e['sessionId']==b['session']and e['backendDescriptorId']==b['backend']['id']and e['windowId']==w['id']
 if not b['events']:assert all(x['status']=='not_observed_in_window'for x in b['findings'])
 assert k.WaitForSingleObject(owned['handle'],0)==0;exitCode=W.DWORD();assert k.GetExitCodeProcess(owned['handle'],ctypes.byref(exitCode));rootExit=next(x for x in phases if x['phase']=='root_exit');assert rootExit['handleSignaled']and exitCode.value==0 and not rootExit['terminationRequested'],'ordinary target did not end normally'
 v=subprocess.run([str(pkg/'trace_report_validate.exe'),str(reportPath)],cwd=pkg,capture_output=True,timeout=10);(case/'validator.json').write_text(json.dumps({'exit':v.returncode,'stdout':v.stdout.decode('utf-8'),'stderr':v.stderr.decode('utf-8')},indent=2)+'\n');assert v.returncode==0
 result.update(result='PASS',analyzerExit=proc.returncode,session=b['session'],nonce=b['session'][9:],pid=process['pid'],creationTimeTicks=process['creationTimeTicks'],architecture='x64',protectionLevel=owned['protectionLevel'],sameCurrentUser=True,parentUserSid=parentSid,targetUserSid=owned['userSid'],ready=ready,ObserverStatus=report['runtimeObservation']['status'],observedRootCount=1,window=w,eventCount=len(b['events']),loss=loss,cleanup=b['cleanup'],rootExit=rootExit,retainedRootHandleSignaled=True,rootResidue=0,validator='PASS',reportSha256=H(reportPath),profile=b['profile'],backend=b['backend'],analyzerSha256=H(an),DLLSha256=H(pkg/'analyzer-m1-instrumentation.dll'),manifestSha256=H(pkg/'PACKAGE_MANIFEST.json'),ZIPSha256=packageRecord['ZIP']['sha256'],loadedInstrumentationModule=dllMods[0],zeroMeaning='only this observation window had no observed approved API entry; no never-uses claim'if not b['events']else'positive entry facts only',fixtureHandshake=False,productionEntry=True)
except Exception as ex:
 result.update(failure=repr(ex),analyzerExit=proc.returncode,attribution='UNKNOWN pending read-only classification')
 (q/'STOP.json').write_text(json.dumps({'item':'A15','result':'FAIL','failure':repr(ex),'retryForbidden':True,'target':str(target)},indent=2)+'\n')
finally:
 (case/'stdout.json').write_bytes(b''.join(stdout));(case/'stderr.jsonl').write_bytes(b''.join(stderr));result['progressPhases']=[x.get('phase')for x in phases];result['captureErrors']=errors
 if owned.get('handle'):result['rootSignaledAtEnd']=k.WaitForSingleObject(owned['handle'],0)==0;k.CloseHandle(owned['handle'])
 (case/'RESULT.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:result.get(k)for k in ['item','result','session','pid','creationTimeTicks','eventCount','loss','cleanup','reportSha256','failure']},ensure_ascii=True),flush=True)
raise SystemExit(0 if result['result']=='PASS'else 1)
