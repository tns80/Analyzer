"""One fixed WP-C final-profile candidate, one formal five-session group. No retries or fallback."""
import pathlib,json,hashlib,sys,subprocess,ctypes,threading,uuid,time
from ctypes import wintypes as W
root=pathlib.Path(__file__).resolve().parent.parent
evidence=root/'wp-c-evidence/final-candidate'
build=root/'build/wp-c-final'
bins=build/'Release'
manifest=evidence/'candidate-identity.json'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,v):
 assert not p.exists(),str(p)
 p.write_text(json.dumps(v,indent=2)+'\n',encoding='utf-8')
def protection_ok():
 record=json.loads((root/'wp-c-evidence/START_PROTECTION.json').read_text())
 for e in record['history']+record['protected']:assert sha(root/e['path'])==e['sha256'],('protected history/input',e['path'])
 prior=json.loads((root/'wp-b-evidence/candidate1/candidate-identity.json').read_text())
 for e in prior['binaries']:assert sha(root/e['path'])==e['sha256'],('historical M1 binary',e['path'])
 assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()==record['checkpoint']
def inputs_ok(m):
 protection_ok()
 for e in m['inputs']:assert sha(root/e['path'])==e['sha256'],e['path']
 for e in m['binaries']:assert sha(root/e['path'])==e['sha256'],e['path']
 for e in m['buildFiles']:assert sha(root/e['path'])==e['sha256'],e['path']
if sys.argv[1]=='freeze':
 assert not manifest.exists()
 source=json.loads((build/'m1-generated/m1-source-build.json').read_text());assert source['profile']=='v04-win32-tz-1' and source['apiIds']==[0,1,2,3]
 dep=json.loads((evidence/'detours-source.json').read_text())
 for e in dep['vendoredFiles']:assert sha(root/'third_party/detours'/e['path'])==e['sha256']
 inputs_ok({'inputs':source['inputs'],'binaries':[],'buildFiles':[]})
 paths=[bins/'analyzer.exe',bins/'analyzer-m1-instrumentation.dll',bins/'m1_oracle_fixture.exe',root/'build/detours-official/lib.X64/detours.lib',bins/'trace_report_validate.exe',bins/'m1_component_tests.exe',bins/'wp_c_profile_tests.exe']
 binaries=[{'path':p.relative_to(root).as_posix(),'sha256':sha(p),'bytes':p.stat().st_size}for p in paths]
 paths=[build/'CMakeCache.txt',*sorted(build.rglob('*.vcxproj')),build/'m1-generated/m1_build_identity.h',build/'m1-generated/m1_dll_identity.h']
 buildfiles=[{'path':p.relative_to(root).as_posix(),'sha256':sha(p)}for p in paths]
 for p in [build/'analyzer_core.vcxproj',build/'analyzer_m1_run.vcxproj',build/'analyzer_m1_instrumentation.vcxproj',build/'analyzer.vcxproj']:
  assert 'ANALYZER_TESTING' not in p.read_text(encoding='utf-8')
 m={'candidate':'WP-C final profile','profile':source['profile'],'apiIds':source['apiIds'],'buildId':source['buildId'],'inputs':source['inputs'],'binaries':binaries,'buildFiles':buildfiles,'parameters':{'durationMs':1000,'maxEvents':1024,'readyMs':5000,'drainMs':500,'naturalMs':1000,'terminationMs':2000},'m1FixBudgetUsed':1,'formalGroupsAllowed':1}
 m['candidateId']=hashlib.sha256(json.dumps(m,sort_keys=True,separators=(',',':')).encode()).hexdigest()
 snap=evidence/'frozen-input-snapshot';assert not snap.exists();snap.mkdir()
 unique={e['path']:e for e in m['inputs']+m['binaries']+m['buildFiles']}
 snapshot=[]
 for path,e in sorted(unique.items()):
  target=snap/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes((root/path).read_bytes());assert sha(target)==e['sha256'];target.chmod(0o444)
  snapshot.append({'path':path,'sha256':e['sha256'],'bytes':target.stat().st_size})
 save(evidence/'frozen-input-snapshot.json',{'candidateId':m['candidateId'],'entries':snapshot});save(manifest,m);subprocess.run(['attrib','+R',str(manifest)],check=True);print(json.dumps({'frozen':m['candidateId'],'buildId':m['buildId'],'binaries':binaries},indent=2));raise SystemExit()
assert sys.argv[1]=='prove'
m=json.loads(manifest.read_text());inputs_ok(m);assert not (evidence/'FORMAL_GROUP_STARTED.json').exists()
save(evidence/'FORMAL_GROUP_STARTED.json',{'candidateId':m['candidateId'],'group':1,'sessions':5,'parameters':m['parameters'],'retryAllowed':False})
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.CreateEventW.argtypes=[W.LPVOID,W.BOOL,W.BOOL,W.LPCWSTR];k.CreateEventW.restype=W.HANDLE
k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
k.GetProcessTimes.argtypes=[W.HANDLE,*([ctypes.POINTER(W.FILETIME)]*4)];k.GetProcessTimes.restype=W.BOOL
k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.WaitForSingleObject.restype=W.DWORD
k.GetExitCodeProcess.argtypes=[W.HANDLE,ctypes.POINTER(W.DWORD)];k.GetExitCodeProcess.restype=W.BOOL
k.SetEvent.argtypes=[W.HANDLE];k.SetEvent.restype=W.BOOL
k.CloseHandle.argtypes=[W.HANDLE];k.CloseHandle.restype=W.BOOL
k.QueryPerformanceCounter.argtypes=[ctypes.POINTER(ctypes.c_longlong)];k.QueryPerformanceCounter.restype=W.BOOL
def qpc():
 v=ctypes.c_longlong();assert k.QueryPerformanceCounter(ctypes.byref(v));return str(v.value)
def creation(h):
 c,x,a,b=W.FILETIME(),W.FILETIME(),W.FILETIME(),W.FILETIME()
 assert k.GetProcessTimes(h,ctypes.byref(c),ctypes.byref(x),ctypes.byref(a),ctypes.byref(b))
 return str((c.dwHighDateTime<<32)|c.dwLowDateTime)
results=[];nonces=set();processes=set()
for index in range(1,6):
 inputs_ok(m);d=evidence/('session-%02d'%index);d.mkdir()
 token=uuid.uuid4().hex;goName='Local\\AnalyzerM1Go'+token;endName='Local\\AnalyzerM1End'+token
 go=k.CreateEventW(None,True,False,goName);end=k.CreateEventW(None,True,False,endName);assert go and end
 phases=[];stderr=[];stdout=[];readerErrors=[];owned={'handle':None,'pid':None,'creation':None};handshake={}
 cmd=[str(bins/'analyzer.exe'),'run','--exe',str(bins/'m1_oracle_fixture.exe'),'--end-target','--duration-ms','1000','--max-events','1024','--json','--verbose','--output',str(d/'report.json'),'--',goName,endName,str(d/'oracle.jsonl')]
 save(d/'invocation.json',{'candidateId':m['candidateId'],'argv':cmd,'environment':'inherited unchanged','shell':False,'formalSession':index})
 proc=subprocess.Popen(cmd,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 def read_err():
  try:
   total=0
   for raw in iter(proc.stderr.readline,b''):
    total+=len(raw);assert total<=65536
    stderr.append(raw)
    v=json.loads(raw.decode('utf-8'));phases.append(v)
    if v.get('phase')=='launch' and v.get('pid'):
     h=k.OpenProcess(0x100000|0x1000,False,v['pid']);assert h
     owned.update(handle=h,pid=v['pid'],creation=creation(h));assert owned['creation']==v['creationTimeTicks']
    if v.get('phase')=='open':
     handshake['goQpc']=qpc();assert k.SetEvent(go);handshake['openSession']=v['session']
    if v.get('phase')=='close':
     handshake['endQpc']=qpc();assert k.SetEvent(end)
  except Exception as ex:readerErrors.append(repr(ex))
 def read_out():
  try:
   total=0
   while True:
    raw=proc.stdout.read(65536)
    if not raw:break
    total+=len(raw);assert total<=32*1024*1024;stdout.append(raw)
  except Exception as ex:readerErrors.append(repr(ex))
 threads=[threading.Thread(target=read_err,daemon=True),threading.Thread(target=read_out,daemon=True)]
 for t in threads:t.start()
 failure=None;summary={'sessionNumber':index,'candidateId':m['candidateId'],'result':'FAIL','ownedRoot':{}};checks={}
 try:
  proc.wait(timeout=30)
  for t in threads:t.join(timeout=2)
  assert all(not t.is_alive() for t in threads),'reader did not finish'
  assert not readerErrors,readerErrors
  checks['analyzerExit']=proc.returncode;assert proc.returncode==0
  report=json.loads(b''.join(stdout).decode('utf-8'));assert report==json.loads((d/'report.json').read_text())
  v=subprocess.run([str(bins/'trace_report_validate.exe'),str(d/'report.json')],capture_output=True,text=True,timeout=5)
  save(d/'validator.json',{'exit':v.returncode,'stdout':v.stdout,'stderr':v.stderr});assert v.returncode==0
  b=report['behavioralObservation'];p=b['process'];w=b['window']
  assert b['status']=='complete' and b['cleanup']=={'status':'confirmed','targetExited':True,'resourcesReleased':True}
  assert b['profile']=={'id':'v04-win32-tz-1','apis':['GetLocalTime','GetTimeZoneInformation','GetDynamicTimeZoneInformation','SystemTimeToTzSpecificLocalTime']}
  assert b['backend']['buildId']==m['buildId'] and b['backend']['dllSha256']==m['binaries'][1]['sha256']
  assert b['session']==handshake['openSession'] and b['session'] not in nonces
  assert p['processId'] not in processes and p['pid']==owned['pid'] and p['creationTimeTicks']==owned['creation']
  nonces.add(b['session']);processes.add(p['processId'])
  launch=next(x for x in phases if x.get('phase')=='launch')
  assert launch['result'] and launch['suspended'] and launch['retainedIndependentHandles'] and launch['requests']==1 and launch['helperRejected']==0
  resumed=next(x for x in phases if x.get('phase')=='resumed');assert resumed['previousSuspendCount']==1 and resumed['payloadCopied']
  oracle=[json.loads(x)for x in (d/'oracle.jsonl').read_text().splitlines()]
  expected=[(0,'not_applicable'),(1,'not_applicable'),(2,'not_applicable'),(3,'null'),(3,'non_null')]
  names=['GetLocalTime','GetTimeZoneInformation','GetDynamicTimeZoneInformation','SystemTimeToTzSpecificLocalTime']
  facts=[];used=set()
  for ordinal,(aid,argument) in enumerate(expected,1):
   called=next(x for x in oracle if x['phase']=='oracle_call' and x['ordinal']==ordinal)
   returned=next(x for x in oracle if x['phase']=='oracle_returned' and x['ordinal']==ordinal)
   assert called['api']==returned['api']==names[aid] and called['timezoneArgument']==returned['timezoneArgument']==argument
   assert called['pid']==returned['pid']==p['pid'] and called['creationTimeTicks']==returned['creationTimeTicks']==p['creationTimeTicks'] and called['tid']==returned['tid']
   assert int(w['openedQpc'])<=int(handshake['goQpc'])<=int(called['qpcTicks'])<int(returned['qpcTicks'])<=int(w['closedQpc'])
   assert returned['outputInspected'] is False
   if aid==0:assert returned['lastError']==0x13579bdf
   context='explicit_argument' if argument=='non_null' else 'system_default_requested'
   matches=[e for e in b['events'] if e['apiId']==aid and e['api']==names[aid] and e['timezoneArgument']==argument and e['timezoneContext']==context and e['tid']==called['tid'] and int(called['qpcTicks'])<=int(e['qpcTicks'])<=int(returned['qpcTicks']) and e['sequence'] not in used]
   assert matches,('missing oracle entry',ordinal,aid,argument)
   event=matches[0];used.add(event['sequence'])
   facts.append({'ordinal':ordinal,'apiId':aid,'api':names[aid],'timezoneArgument':argument,'fixtureCalled':True,'fixtureReturned':True,'analyzerObserved':True,'timezoneContext':context,'sequence':event['sequence'],'callQpc':called['qpcTicks'],'returnQpc':returned['qpcTicks']})
  assert len(b['events'])>=5
  assert [e['sequence'] for e in b['events']]==list(range(1,len(b['events'])+1))
  for e in b['events']:
   assert e['pid']==p['pid'] and e['creationTimeTicks']==p['creationTimeTicks'] and e['architecture']=='x64'
   assert 0<=e['apiId']<=3 and e['api']==names[e['apiId']]
   assert not set(e).intersection(['pointerAddress','pointerValue','TIME_ZONE_INFORMATION','SYSTEMTIME','Bias','returnValue','caller','stack'])
  exiting=next(x for x in oracle if x['phase']=='exiting')
  assert all(e['processEvidenceId']==p['processEvidenceId'] and e['sessionId']==b['session'] and e['windowId']==w['id'] and e['backendDescriptorId']==b['backend']['id'] for e in b['events'])
  loss=b['loss'];assert loss['droppedKnown']==0 and loss['lossUnknown'] is False and loss['produced']==loss['consumed']==loss['retained']==len(b['events'])
  h=owned['handle'];assert h and creation(h)==p['creationTimeTicks'] and k.WaitForSingleObject(h,0)==0
  exitCode=W.DWORD();assert k.GetExitCodeProcess(h,ctypes.byref(exitCode)) and exitCode.value==0 and exiting['exitCode']==0
  assert w['ready'] and w['gate']=='closed' and w['quiescence']==w['drain']=='confirmed' and w['integrity']=='complete'
  root_exit=next(x for x in phases if x.get('phase')=='root_exit');assert root_exit['handleSignaled'] and root_exit['exitCode']==0 and not root_exit['terminationRequested']
  assert [x.get('phase')for x in phases]==['launch','resumed','ready','open','close','window_frozen','root_exit','cleanup']
  summary.update(session=b['session'],nonce=b['session'][9:],pid=p['pid'],creationTimeTicks=p['creationTimeTicks'],eventSequences=[e['sequence']for e in b['events']],fixtureCalled=True,fixtureReturned=True,analyzerObserved=True,lastErrorPreserved=True,oracleFacts=facts,validatorResult='PASS',loss=loss,cleanup=b['cleanup'],reportSha256=sha(d/'report.json'),rootExitCode=exitCode.value,result='PASS')
 except Exception as ex:
  failure=repr(ex);summary.update(failure=failure,attribution='UNKNOWN pending read-only evidence classification',analyzerExit=proc.returncode)
 finally:
  (d/'stderr.jsonl').write_bytes(b''.join(stderr));(d/'stdout.json').write_bytes(b''.join(stdout))
  if owned['handle']:
   summary['ownedRoot']={'pid':owned['pid'],'creationTimeTicks':owned['creation'],'handleSignaled':k.WaitForSingleObject(owned['handle'],0)==0};k.CloseHandle(owned['handle'])
  k.CloseHandle(go);k.CloseHandle(end)
  summary['progressPhases']=[x.get('phase')for x in phases];summary['handshake']=handshake
  save(d/'result.json',summary)
 inputs_ok(m);results.append(summary);print(json.dumps({'formalSession':index,'result':summary['result'],'session':summary.get('session'),'failure':failure}),flush=True)
 if failure:break
save(evidence/'formal-group-result.json',{'candidateId':m['candidateId'],'formalGroup':1,'result':'PASS' if len(results)==5 and all(x['result']=='PASS'for x in results)else 'FAIL','sessions':results,'m1FixBudgetUsed':1,'retryForbidden':True})
raise SystemExit(0 if len(results)==5 and all(x['result']=='PASS'for x in results)else 1)
