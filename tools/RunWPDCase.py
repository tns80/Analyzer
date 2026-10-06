"""One finite WP-D case per immutable directory; stop on first failure; no retries."""
import pathlib,json,hashlib,subprocess,sys,threading,uuid,ctypes,copy
from ctypes import wintypes as W
sys.stdout.reconfigure(encoding='utf-8')
r=pathlib.Path(__file__).resolve().parent.parent;d=r/'wp-d-evidence'
J=lambda p:json.loads(p.read_text(encoding='utf-8-sig'))
H=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,v):
 assert not p.exists(),str(p)
 p.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
assert not (d/'FIRST_FORMAL_FAILURE.json').exists(),'STOP prior failure'
name,mode=sys.argv[1:3];case=d/'acceptance'/name;assert not case.exists(),'NO RETRY';case.mkdir(parents=True)
eq=J(d/'FINAL_RELEASE_IDENTITY.json')
for e in eq['binaries']:assert H(r/e['path'])==e['sha256'],e['path']
release=d/'final-release';fixture=d/'harness-bin/wp_d_fixture.exe';validator=release/'trace_report_validate.exe'
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.CreateEventW.argtypes=[W.LPVOID,W.BOOL,W.BOOL,W.LPCWSTR];k.CreateEventW.restype=W.HANDLE
k.SetEvent.argtypes=[W.HANDLE];k.SetEvent.restype=W.BOOL
k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
k.GetProcessTimes.argtypes=[W.HANDLE,*([ctypes.POINTER(W.FILETIME)]*4)];k.GetProcessTimes.restype=W.BOOL
k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.WaitForSingleObject.restype=W.DWORD
k.GetExitCodeProcess.argtypes=[W.HANDLE,ctypes.POINTER(W.DWORD)];k.GetExitCodeProcess.restype=W.BOOL
k.CloseHandle.argtypes=[W.HANDLE];k.CloseHandle.restype=W.BOOL
k.QueryPerformanceCounter.argtypes=[ctypes.POINTER(ctypes.c_longlong)];k.QueryPerformanceCounter.restype=W.BOOL
def ticks():
 v=ctypes.c_longlong();assert k.QueryPerformanceCounter(ctypes.byref(v));return str(v.value)
def creation(h):
 c,x,a,b=W.FILETIME(),W.FILETIME(),W.FILETIME(),W.FILETIME();assert k.GetProcessTimes(h,ctypes.byref(c),ctypes.byref(x),ctypes.byref(a),ctypes.byref(b));return str((c.dwHighDateTime<<32)|c.dwLowDateTime)
token=uuid.uuid4().hex;gn='Local\\WPDGo'+token;en='Local\\WPDEnd'+token;go=k.CreateEventW(None,True,False,gn);end=k.CreateEventW(None,True,False,en);assert go and end
phases=[];stderr=[];stdout=[];errors=[];owned={};handshake={}
exe=pathlib.Path(sys.argv[3]) if len(sys.argv)>3 else fixture
analyzer=pathlib.Path(sys.argv[4]) if len(sys.argv)>4 else release/'analyzer.exe'
duration=10000 if mode=='limit' else 1000;maximum=64 if mode=='partial' else 1024
oracle=case/'oracle.jsonl';reportPath=case/'report.json'
if mode=='ready':cmd=[str(d/'harness-bin/wp_d_source_harness.exe'),'ready',str(fixture),str(oracle),str(reportPath)]
else:
 args=['-n','3','127.0.0.1'] if mode=='ordinary' else [mode,gn,en,str(oracle)]
 cmd=[str(analyzer),'run','--exe',str(exe),'--end-target','--duration-ms',str(duration),'--max-events',str(maximum),'--json','--verbose','--output',str(reportPath),'--',*args]
save(case/'STARTED.json',{'formal':True,'argv':cmd,'mode':mode,'candidateId':eq['candidateId'],'productionRebuilt':False,'targetSha256':H(exe),'fixtureCadenceMs':8 if mode=='limit' else 5 if mode=='partial' else 0,'expectedCalls':1024 if mode=='limit' else 65 if mode=='partial' else 0 if mode in ['zero','early','ready'] else 1,'retryAllowed':False,'environment':'inherited unchanged','shell':False})
proc=subprocess.Popen(cmd,cwd=r,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
def readerr():
 try:
  total=0
  for raw in iter(proc.stderr.readline,b''):
   total+=len(raw);assert total<=65536;stderr.append(raw);v=json.loads(raw.decode('utf-8'));phases.append(v)
   if v.get('phase')=='launch' and v.get('pid'):
    h=k.OpenProcess(0x100000|0x1000,False,v['pid']);assert h;owned.update(handle=h,pid=v['pid'],creation=creation(h));assert owned['creation']==v['creationTimeTicks']
   if v.get('phase')=='open' and mode not in ['ready','ordinary']:
    handshake['goQpc']=ticks();handshake['session']=v['session'];assert k.SetEvent(go)
   if v.get('phase')=='close' and mode not in ['ready','ordinary','controlled']:
    handshake['endQpc']=ticks();assert k.SetEvent(end)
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
result={'name':name,'mode':mode,'candidateId':eq['candidateId'],'result':'FAIL'}
try:
 proc.wait(timeout=30)
 for t in threads:t.join(timeout=2)
 assert all(not t.is_alive()for t in threads),'reader still running'
 assert not errors,errors
 raw=b''.join(stdout);assert reportPath.exists(),'report missing';report=J(reportPath)
 if mode!='ready':assert json.loads(raw.decode('utf-8'))==report,'stdout is not single report JSON'
 else:assert json.loads(raw.decode('utf-8'))['result']=='PASS','READY harness failed'
 b=report['behavioralObservation'];w=b['window'];loss=b['loss'];p=b['process']
 v=subprocess.run([str(validator),str(reportPath)],capture_output=True,timeout=10);save(case/'validator.json',{'exit':v.returncode,'stdout':v.stdout.decode('utf-8'),'stderr':v.stderr.decode('utf-8')});assert v.returncode==0,'revision6 validator rejection'
 assert owned.get('handle'),'no independently retained root'
 assert k.WaitForSingleObject(owned['handle'],0)==0,'root not signaled'
 exitCode=W.DWORD();assert k.GetExitCodeProcess(owned['handle'],ctypes.byref(exitCode))
 assert b['cleanup']=={'status':'confirmed','targetExited':True,'resourcesReleased':True},'cleanup unconfirmed'
 launch=next(x for x in phases if x.get('phase')=='launch');assert launch['result'] and launch['suspended'] and launch['retainedIndependentHandles'] and launch['requests']==1 and launch['helperRejected']==0,'launch ownership/helper'
 if p is not None:
  assert p['pid']==owned['pid'] and p['creationTimeTicks']==owned['creation'] and p['processId']=='p:'+str(p['pid'])+':'+p['creationTimeTicks']
 assert b['profile']=={'id':'v04-win32-tz-1','apis':['GetLocalTime','GetTimeZoneInformation','GetDynamicTimeZoneInformation','SystemTimeToTzSpecificLocalTime']}
 assert b['backend']['buildId']==eq['buildId'] and b['backend']['dllSha256']==eq['binaries'][1]['sha256']
 if mode in ['zero','controlled','limit','unicode','ordinary']:
  assert proc.returncode==0 and b['status']=='complete','incomplete positive/zero session'
  assert w['ready'] and w['gate']=='closed' and w['quiescence']==w['drain']=='confirmed' and w['counterConsistency'] and w['integrity']=='complete'
  assert loss['droppedKnown']==0 and loss['lossUnknown'] is False and loss['produced']==loss['consumed']==loss['retained']==len(b['events'])
 if mode=='zero':assert len(b['events'])==0 and all(f['status']=='not_observed_in_window'for f in b['findings']),'invalid finite zero'
 if mode in ['early','ready']:
  assert (proc.returncode in [7,8] if mode=='early' else proc.returncode==0),'incomplete path wrong exit'
  assert b['status']!='complete' and not b['events'] and all(f['status']=='unknown'for f in b['findings']),'false complete/negative on failed zero'
 if mode=='partial':
  assert proc.returncode==8 and report['analysis']['status']=='partial' and b['status']=='partial','wrong partial status'
  assert loss['produced']==loss['consumed']==65 and loss['retained']==64 and loss['discardedKnown']==loss['droppedKnown']==1 and loss['lossUnknown'] is False,'unexpected known loss'
  assert len(b['events'])==64 and w['integrity']=='incomplete' and w['ready'] and w['gate']=='closed' and w['drain']==w['quiescence']=='confirmed'
  assert all(report['capabilityResults'][i]['status']=='COMPLETE'for i in range(8)),'static/Observer source degraded'
  assert any(e['source']=='static'for e in report['evidence']) and any(e['source']=='runtime'for e in report['evidence']),'prior facts removed'
 rootExit=next(x for x in phases if x.get('phase')=='root_exit');assert rootExit['handleSignaled']
 if mode=='controlled':assert rootExit['terminationRequested'] and exitCode.value==0x40000001,'controlled termination not proved'
 facts={e['id']:e for e in report['evidence']};assert len(facts)==len(report['evidence'])
 for e in b['events']:
  assert e['evidenceId']in facts and e['processEvidenceId']in facts
  assert e['pid']==p['pid'] and e['creationTimeTicks']==p['creationTimeTicks'] and e['sessionId']==b['session'] and e['backendDescriptorId']==b['backend']['id'] and e['windowId']==w['id']
  assert int(w['openedQpc'])<=int(e['qpcTicks'])<=int(w['closedQpc'])
 if mode not in ['ready','ordinary']:
  oracleRows=[json.loads(x)for x in oracle.read_text(encoding='utf-8').splitlines()]
  calls=[x for x in oracleRows if x['phase']=='called'];returns=[x for x in oracleRows if x['phase']=='returned'];expected=1024 if mode=='limit'else 65 if mode=='partial'else 0 if mode in ['zero','early']else 1
  assert len(calls)==len(returns)==expected,'oracle count'
  for call,returned in zip(calls,returns):
   assert call['ordinal']==returned['ordinal'] and call['pid']==returned['pid']==owned['pid'] and call['creationTimeTicks']==returned['creationTimeTicks']==owned['creation']
   assert int(handshake['goQpc'])<=int(call['qpcTicks'])<int(returned['qpcTicks'])<=int(w['closedQpc']),'oracle not in open window'
  if mode in ['controlled','limit','unicode','partial']:
   count=64 if mode=='partial'else expected;assert len(b['events'])==count
   for i,e in enumerate(b['events']):assert e['apiId']==0 and e['sequence']==i+1 and calls[i]['tid']==e['tid'] and int(calls[i]['qpcTicks'])<=int(e['qpcTicks'])<=int(returns[i]['qpcTicks'])
  result['oracleCalled']=len(calls);result['oracleReturned']=len(returns)
 encode=lambda x:len(json.dumps(x,ensure_ascii=False,separators=(',',':')).encode('utf-8'))
 traceFacts=[e for e in report['evidence']if e['source']=='trace'];evidenceBytes=2+sum(encode(e)for e in traceFacts)+max(0,len(traceFacts)-1)
 charge=4+encode('behavioralObservation')+1+encode(b)+encode('evidence')+1+evidenceBytes+encode('capabilityResults')+1+2+encode(report['capabilityResults'][8])
 tf=copy.deepcopy(b['findings'])
 for x in tf:x.pop('evidenceIds',None)
 terminal=encode({'loss':loss,'window':w,'cleanup':b['cleanup'],'findings':tf,'status':b['status'],'capabilityResults':[report['capabilityResults'][8]]})
 assert charge<=8388608 and terminal<=16384 and charge-terminal<=8388608-16384,'behavior/terminal budget'
 result.update(result='PASS',analyzerExit=proc.returncode,session=b['session'],pid=owned['pid'],creationTimeTicks=owned['creation'],profile=b['profile'],backend=b['backend'],window=w,eventCount=len(b['events']),eventSequences=[e['sequence']for e in b['events']],loss=loss,cleanup=b['cleanup'],rootExit=rootExit,retainedRootHandleSignaled=True,rootResidue=0,reportSha256=H(reportPath),validator='PASS',behavioralAdditionsBytes=charge,terminalBytes=terminal,terminalReserveRemaining=16384-terminal,staticRuntimeEvidenceIds=[e['id']for e in report['evidence']if e['source']!='trace'])
except Exception as ex:
 result.update(failure=repr(ex),analyzerExit=proc.returncode,attribution='UNKNOWN pending read-only classification')
 save(d/'FIRST_FORMAL_FAILURE.json',{'case':name,'mode':mode,'failure':repr(ex),'evidence':str(case),'retryForbidden':True})
finally:
 (case/'stderr.jsonl').write_bytes(b''.join(stderr));(case/'stdout.json').write_bytes(b''.join(stdout))
 result['phases']=[x.get('phase')for x in phases];result['readerErrors']=errors;result['handshake']=handshake
 if owned.get('handle'):
  result['rootSignaledAtEnd']=k.WaitForSingleObject(owned['handle'],0)==0;k.CloseHandle(owned['handle'])
 k.CloseHandle(go);k.CloseHandle(end)
 save(case/'RESULT.json',result)
for e in eq['binaries']:assert H(r/e['path'])==e['sha256']
print(json.dumps({k:result.get(k)for k in ['name','mode','result','session','pid','eventCount','loss','cleanup','failure']},ensure_ascii=True),flush=True)
raise SystemExit(0 if result['result']=='PASS'else 1)
