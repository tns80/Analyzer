#include "m1_run.h"
#include "m1_instrumentation_asset.h"
#include "runtime.h"
#include "m1_build_identity.h"
#include "m1_dll_identity.h"
#include <detours.h>
#include <bcrypt.h>
#include <chrono>
#include <memory>
namespace analyzer::m1 {
namespace {
thread_local LaunchPolicy* current=nullptr;
std::uint64_t creationOf(HANDLE h){FILETIME c{},x{},k{},u{};if(!GetProcessTimes(h,&c,&x,&k,&u))throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Cannot query retained creation",GetLastError());return (std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime;}
std::uint64_t qpc(){LARGE_INTEGER q{};if(!QueryPerformanceCounter(&q))throw Error(5,"INTERNAL_ERROR","behavioralObservation","QPC unavailable");return static_cast<std::uint64_t>(q.QuadPart);}
BOOL WINAPI createOne(LPCWSTR app,LPWSTR cmd,LPSECURITY_ATTRIBUTES pa,LPSECURITY_ATTRIBUTES ta,BOOL inherit,DWORD flags,LPVOID environment,LPCWSTR directory,LPSTARTUPINFOW si,LPPROCESS_INFORMATION pi){
 auto* p=current;if(!p||!p->admit(app,cmd,pa,ta,inherit,flags,environment,directory,si)){SetLastError(ERROR_ACCESS_DENIED);return FALSE;}
 if(!CreateProcessW(app,cmd,pa,ta,inherit,flags,environment,directory,si,pi)){p->rootWin32Error=GetLastError();return FALSE;}
 p->pid=pi->dwProcessId;
 FILETIME c{},x{},k{},u{};if(GetProcessTimes(pi->hProcess,&c,&x,&k,&u))p->creation=(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime;
 HANDLE ph=INVALID_HANDLE_VALUE,th=INVALID_HANDLE_VALUE;
 if(!p->creation||!DuplicateHandle(GetCurrentProcess(),pi->hProcess,GetCurrentProcess(),&ph,0,FALSE,DUPLICATE_SAME_ACCESS)||!DuplicateHandle(GetCurrentProcess(),pi->hThread,GetCurrentProcess(),&th,0,FALSE,DUPLICATE_SAME_ACCESS)){
  p->ownershipError=GetLastError();if(ph!=INVALID_HANDLE_VALUE)CloseHandle(ph);if(th!=INVALID_HANDLE_VALUE)CloseHandle(th);
  TerminateProcess(pi->hProcess,~0u);WaitForSingleObject(pi->hProcess,2000);CloseHandle(pi->hThread);CloseHandle(pi->hProcess);SetLastError(p->ownershipError);return FALSE;
 }
 p->process=Handle(ph);p->thread=Handle(th);return TRUE;
}
bool close(Handle& h){if(h.h==INVALID_HANDLE_VALUE)return true;bool ok=CloseHandle(h.h)!=FALSE;h.h=INVALID_HANDLE_VALUE;return ok;}
bool releaseFile(File& f){bool ok=close(f.handle);for(auto& h:f.parents)ok=close(h)&&ok;return ok;}
struct View {Shared* s=nullptr;~View(){if(s)UnmapViewOfFile(s);}bool release(){if(!s)return true;bool ok=UnmapViewOfFile(s)!=FALSE;s=nullptr;return ok;}};
struct Attributes {std::vector<BYTE>bytes;LPPROC_THREAD_ATTRIBUTE_LIST list=nullptr;~Attributes(){if(list)DeleteProcThreadAttributeList(list);}};
void identity(LaunchPolicy& root,File& file){
 if(GetProcessId(root.process.h)!=root.pid||creationOf(root.process.h)!=root.creation)throw Error(7,"TARGET_IDENTITY_MISMATCH","behavioralObservation","Retained tuple mismatch");
 wchar_t path[32768]{};DWORD n=32768;if(!QueryFullProcessImageNameW(root.process.h,0,path,&n))throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Cannot query image",GetLastError());
 File image(std::wstring(path,n));BY_HANDLE_FILE_INFORMATION info{};if(!GetFileInformationByHandle(image.handle.h,&info))throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Cannot query image file",GetLastError());
 if(_wcsicmp(image.path.c_str(),file.path.c_str())||info.dwVolumeSerialNumber!=file.initial.dwVolumeSerialNumber||info.nFileIndexHigh!=file.initial.nFileIndexHigh||info.nFileIndexLow!=file.initial.nFileIndexLow||image.hash()!=file.hash())throw Error(7,"TARGET_IDENTITY_MISMATCH","behavioralObservation","Image file identity/hash mismatch");
 USHORT process=0,native=0;if(!IsWow64Process2(root.process.h,&process,&native)||process!=IMAGE_FILE_MACHINE_UNKNOWN||native!=IMAGE_FILE_MACHINE_AMD64)throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Retained process is not verified x64",GetLastError());file.check();
}
std::wstring instrumentationPath(){wchar_t p[32768]{};DWORD n=GetModuleFileNameW(nullptr,p,32768);if(!n||n>=32768)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot locate Analyzer");return (fs::path(std::wstring(p,n)).parent_path()/L"analyzer-m1-instrumentation.dll").wstring();}
void send(const Progress& progress,const char* phase,const Json& fields=Json::object()){if(progress){Json x=fields;x["phase"]=phase;progress(x);}}
}
Result run(const Options& options,const std::function<bool()>& cancelled,const Progress& progress){
 auto out=analyze(options.exe);rev6::ExitFacts facts;
 if(out.exitCode){rev6::projectReport(out,{rev6::Request::Entry::run},rev6::emptyObservation("unavailable"),true);return out;}
 auto b=rev6::emptyObservation("unavailable");b["profile"]={{"id",profileId},{"apis",Json::array({rev6::apis[0],rev6::apis[1],rev6::apis[2],rev6::apis[3]})}};bool collectionEstablished=false;
 LaunchPolicy root;Handle mapping,nul;View view;std::unique_ptr<File> exe;std::unique_ptr<InstrumentationAsset> dll;bool startupReleased=true,identityVerified=false,ready=false,opened=false,quiescent=false,drained=false,unknownLoss=false,windowGood=false,targetExited=false;
 std::uint64_t openedQpc=0,closedQpc=0,previous=0,discarded=0;DWORD detoursError=0;
 try{
  exe=std::make_unique<File>(options.exe);if(exe->hash()!=out.report["application"]["sha256"].get<std::string>())throw Error(7,"TARGET_IDENTITY_MISMATCH","behavioralObservation","Preflight EXE changed");
  const auto& pe=out.report["staticAnalysis"]["pe"];if(pe["machine"]!=IMAGE_FILE_MACHINE_AMD64||pe["format"]!="PE32+"||pe["isDll"]!=false)throw Error(7,"ARCHITECTURE_UNSUPPORTED","behavioralObservation","M1 admits native x64 EXE only");
  dll=std::make_unique<InstrumentationAsset>(instrumentationPath(),M1_DLL_SHA256,M1_DLL_BYTES);
  const auto dllName=utf8(dll->path);if(dll->path.size()>=1024)throw Error(3,"INPUT_UNSUPPORTED","behavioralObservation","Instrumentation path exceeds bound");for(unsigned char c:dllName)if(c>127)throw Error(3,"INPUT_UNSUPPORTED","behavioralObservation","Detours DLL path must be ASCII");
  BYTE nonce[16]{};if(BCryptGenRandom(nullptr,nonce,16,BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)throw Error(5,"RANDOM_FAILURE","behavioralObservation","Nonce unavailable");
  std::string hex;for(BYTE c:nonce){hex+="0123456789abcdef"[c>>4];hex+="0123456789abcdef"[c&15];}b["session"]="behavior:"+hex;b["backend"]=rev6::backendDescriptor(M1_BUILD_ID,M1_DLL_SHA256);collectionEstablished=true;b["status"]="failed";b["cleanup"]={{"status","unconfirmed"},{"targetExited",false},{"resourcesReleased",false}};
  HANDLE raw=CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_READWRITE,0,mappingBytes,nullptr);if(!raw)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot create bounded mapping",GetLastError());mapping=Handle(raw);
  view.s=static_cast<Shared*>(MapViewOfFile(mapping.h,FILE_MAP_ALL_ACCESS,0,0,mappingBytes));if(!view.s)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot map bounded view",GetLastError());
  auto* s=view.s;s->magic=magic;s->version=version;memcpy(s->nonce,nonce,16);memcpy(s->buildId,M1_BUILD_ID,sizeof(M1_BUILD_ID));memcpy(s->profile,profileId,sizeof(profileId));s->window=1;
  b["window"]={{"id",b["session"].get<std::string>()+":window:1"},{"ready",false},{"gate","not_opened"},{"openedQpc",nullptr},{"closedQpc",nullptr},{"inflight",0},{"quiescence","unconfirmed"},{"drain","unconfirmed"},{"counterConsistency",false},{"integrity","incomplete"}};
  SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE nr=CreateFileW(L"NUL",GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,nullptr);if(nr==INVALID_HANDLE_VALUE)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot isolate target streams",GetLastError());nul=Handle(nr);
  Attributes attr;SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,1,0,&bytes);if(!bytes||bytes>65536)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Attribute budget");attr.bytes.resize(bytes);attr.list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr.bytes.data());
  if(!InitializeProcThreadAttributeList(attr.list,1,0,&bytes)||!UpdateProcThreadAttribute(attr.list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,&nr,sizeof(nr),nullptr,nullptr))throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot isolate inherited handles",GetLastError());
  STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;si.StartupInfo.hStdInput=si.StartupInfo.hStdOutput=si.StartupInfo.hStdError=nr;si.lpAttributeList=attr.list;
  root.application=exe->path;root.command=quoteArgument(exe->path);for(auto& a:options.arguments)root.command+=L" "+quoteArgument(a);root.cwd=fs::path(exe->path).parent_path().wstring();root.flags=CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT;root.startup=&si.StartupInfo;
  auto command=root.command;PROCESS_INFORMATION pi{};current=&root;
  BOOL launched=DetourCreateProcessWithDllExW(root.application.c_str(),command.data(),nullptr,nullptr,TRUE,root.flags,nullptr,root.cwd.c_str(),&si.StartupInfo,&pi,dllName.c_str(),createOne);detoursError=GetLastError();current=nullptr;
  send(progress,"launch",{{"result",launched!=FALSE},{"requests",root.requests},{"helperRejected",root.helperRejected},{"rootWin32Error",root.rootWin32Error},{"ownershipError",root.ownershipError},{"detoursFinalError",launched?Json(nullptr):Json(detoursError)},{"pid",root.pid},{"creationTimeTicks",std::to_string(root.creation)},{"suspended",launched!=FALSE},{"retainedIndependentHandles",root.process.h!=INVALID_HANDLE_VALUE&&root.thread.h!=INVALID_HANDLE_VALUE}});
  if(launched){CloseHandle(pi.hThread);CloseHandle(pi.hProcess);}startupReleased=close(nul);DeleteProcThreadAttributeList(attr.list);attr.list=nullptr;
  if(!launched)throw Error(8,"BEHAVIORAL_LAUNCH_FAILED","behavioralObservation","Detours launch failed; final error is not an internal root cause",detoursError);
  identity(root,*exe);identityVerified=true;s->expectedPid=root.pid;s->creation=root.creation;
  b["process"]={{"processId","p:"+std::to_string(root.pid)+":"+std::to_string(root.creation)},{"pid",root.pid},{"creationTimeTicks",std::to_string(root.creation)},{"architecture","x64"},{"imagePath",out.report["application"]["path"]},{"applicationSha256",out.report["application"]["sha256"]},{"processEvidenceId",""}};
  b["process"]["processEvidenceId"]=rev6::processEvidence(b)["id"];
  HANDLE targetMap=nullptr;if(!DuplicateHandle(GetCurrentProcess(),mapping.h,root.process.h,&targetMap,0,FALSE,DUPLICATE_SAME_ACCESS))throw Error(8,"BEHAVIORAL_PAYLOAD_FAILED","behavioralObservation","Mapping duplication failed",GetLastError());
  Payload payload{};payload.magic=magic;payload.version=version;payload.mappingHandle=reinterpret_cast<std::uintptr_t>(targetMap);memcpy(payload.nonce,nonce,16);payload.pid=root.pid;payload.creation=root.creation;memcpy(payload.buildId,M1_BUILD_ID,sizeof(M1_BUILD_ID));memcpy(payload.profile,profileId,sizeof(profileId));wcscpy_s(payload.dllPath,dll->path.c_str());
  if(!DetourCopyPayloadToProcess(root.process.h,payloadGuid,&payload,sizeof(payload)))throw Error(8,"BEHAVIORAL_PAYLOAD_FAILED","behavioralObservation","Payload copy failed",GetLastError());
  const DWORD suspendCount=ResumeThread(root.thread.h);send(progress,"resumed",{{"pid",root.pid},{"previousSuspendCount",suspendCount},{"payloadCopied",true}});if(suspendCount!=1)throw Error(8,"BEHAVIORAL_RESUME_FAILED","behavioralObservation","Unexpected suspend count",GetLastError());
  const auto readyStart=GetTickCount64();while(read32(&s->ready)==0&&GetTickCount64()-readyStart<5000&&WaitForSingleObject(root.process.h,0)==WAIT_TIMEOUT&&!cancelled())Sleep(1);
  ready=read32(&s->ready)==1&&s->hookError==0&&s->readyPid==root.pid&&s->readyCreation==root.creation&&!memcmp(s->readyNonce,nonce,16)&&!strcmp(s->readyBuild,M1_BUILD_ID)&&!strcmp(s->readyProfile,profileId);
  if(!ready)throw Error(8,"BEHAVIORAL_READY_FAILED","behavioralObservation","READY missing or identity mismatch");
  identity(root,*exe);b["window"]["ready"]=true;send(progress,"ready",{{"session",b["session"]},{"pid",root.pid},{"creationTimeTicks",std::to_string(root.creation)},{"profile",profileId},{"buildId",M1_BUILD_ID}});
  out=observeWithStatic({root.pid,exe->path,L"",1,0},std::move(out));if(out.exitCode)throw Error(out.exitCode,"OBSERVER_FAILED","behavioralObservation","Observer snapshot incomplete");
  identity(root,*exe);openedQpc=qpc();opened=true;b["window"]["openedQpc"]=std::to_string(openedQpc);b["window"]["gate"]="open";InterlockedExchange(&s->gate,1);
  send(progress,"open",{{"session",b["session"]},{"pid",root.pid},{"qpc",std::to_string(openedQpc)}});
  std::uint64_t drainDeadline=UINT64_MAX;auto consume=[&](){
   for(unsigned i=0;i<queueSlots;++i){if(GetTickCount64()>=drainDeadline||!tryLock(s))break;if(!s->count){unlock(s);break;}Slot e=s->slots[s->tail];s->tail=(s->tail+1)%queueSlots;--s->count;InterlockedIncrement64(&s->consumed);unlock(s);
    bool valid=validSlot(e,*s,previous,openedQpc);if(!valid){unknownLoss=true;++discarded;continue;}previous=e.sequence;
    if(b["events"].size()>=options.maxEvents){++discarded;continue;}
    const auto& p=b["process"];Json event={{"eventId",b["session"].get<std::string>()+":event:"+std::to_string(e.sequence)},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},{"processId",p["processId"]},{"pid",p["pid"]},{"creationTimeTicks",p["creationTimeTicks"]},{"architecture","x64"},{"tid",e.tid},{"sequence",e.sequence},{"qpcTicks",std::to_string(e.qpc)},{"receivedAt",now()},{"apiId",e.api},{"api",rev6::apis[e.api]},{"timezoneArgument",e.api==3?(e.reserved[0]==1?"null":"non_null"):"not_applicable"},{"timezoneContext",e.api==3&&e.reserved[0]==2?"explicit_argument":"system_default_requested"},{"processEvidenceId",p["processEvidenceId"]},{"evidenceId",""}};
    event["evidenceId"]=rev6::apiEvidence(b,event)["id"];b["events"].push_back(event);
   }
  };
  auto start=GetTickCount64();while(GetTickCount64()-start<options.durationMs&&!cancelled()&&WaitForSingleObject(root.process.h,0)==WAIT_TIMEOUT){consume();Sleep(1);}
  InterlockedExchange(&s->gate,0);auto stop=GetTickCount64();while(read32(&s->inflight)!=0&&GetTickCount64()-stop<500)Sleep(1);
  quiescent=read32(&s->inflight)==0;closedQpc=qpc();b["window"]["gate"]="closed";b["window"]["closedQpc"]=std::to_string(closedQpc);
  if(quiescent){drainDeadline=stop+500;consume();drained=s->count==0&&GetTickCount64()<=drainDeadline;}else unknownLoss=true;
  windowGood=quiescent&&drained&&!cancelled();for(const auto& event:b["events"])if(std::stoull(event["qpcTicks"].get<std::string>())>closedQpc)windowGood=false;
  send(progress,"close",{{"session",b["session"]},{"qpc",std::to_string(closedQpc)},{"recordingQuiescence",quiescent},{"drain",drained},{"retained",b["events"].size()}});
 }catch(const Error& e){current=nullptr;if(e.exitCode==3||e.exitCode==4||e.exitCode==7)facts.input=e.exitCode;else if(e.exitCode==5)facts.internal=true;else if(e.exitCode==2)facts.argument=true;
  send(progress,"failure",{{"code",e.code},{"nativeError",e.native},{"message",e.what()},{"classification","NOT_ASSUMED"}});
 }catch(const std::exception& e){current=nullptr;facts.internal=true;send(progress,"failure",{{"message",e.what()},{"classification","Analyzer integration defect"}});
 }
 if(view.s){
  auto* s=view.s;InterlockedExchange(&s->gate,0);
  if(opened&&!closedQpc){auto stop=GetTickCount64();while(read32(&s->inflight)!=0&&GetTickCount64()-stop<500)Sleep(1);quiescent=read32(&s->inflight)==0;closedQpc=qpc();b["window"]["gate"]="closed";b["window"]["closedQpc"]=std::to_string(closedQpc);}
  const auto produced=read64(&s->produced),consumed=read64(&s->consumed),queue=read64(&s->queueLoss),contention=read64(&s->contentionLoss),known=read64(&s->droppedKnown);
  const bool counters=produced>=0&&consumed>=0&&queue>=0&&contention>=0&&known==queue+contention&&read64(&s->enqueued)==consumed&&static_cast<std::uint64_t>(consumed)==b["events"].size()+discarded&&produced==consumed+queue+contention;
  b["loss"]={{"produced",static_cast<std::uint64_t>(produced)},{"consumed",static_cast<std::uint64_t>(consumed)},{"retained",b["events"].size()},{"droppedKnown",static_cast<std::uint64_t>(known)+discarded},{"queueLoss",static_cast<std::uint64_t>(queue)},{"contentionLoss",static_cast<std::uint64_t>(contention)},{"discardedKnown",discarded},{"lossUnknown",unknownLoss||!counters}};
  b["window"]["inflight"]=quiescent?0:static_cast<unsigned>(read32(&s->inflight));b["window"]["quiescence"]=quiescent?"confirmed":"unconfirmed";b["window"]["drain"]=drained?"confirmed":"unconfirmed";b["window"]["counterConsistency"]=counters;
  windowGood=windowGood&&identityVerified&&ready&&counters&&known==0&&discarded==0&&!unknownLoss;
  send(progress,"window_frozen",{{"session",b["session"]},{"windowGood",windowGood},{"loss",b["loss"]},{"producerSegmentOnly",true}});
 }
 if(root.process.h!=INVALID_HANDLE_VALUE){
  DWORD wait=WaitForSingleObject(root.process.h,1000);bool terminated=false;
  if(wait==WAIT_TIMEOUT){try{if(exe)identity(root,*exe);else if(GetProcessId(root.process.h)!=root.pid||creationOf(root.process.h)!=root.creation)throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Cleanup ownership not verified");
    terminated=TerminateProcess(root.process.h,0x40000001)!=FALSE;wait=WaitForSingleObject(root.process.h,2000);
   }catch(const Error&){facts.input=7;}}
  targetExited=wait==WAIT_OBJECT_0;DWORD exitCode=STILL_ACTIVE;if(targetExited)GetExitCodeProcess(root.process.h,&exitCode);
  send(progress,"root_exit",{{"pid",root.pid},{"creationTimeTicks",std::to_string(root.creation)},{"handleSignaled",targetExited},{"terminationRequested",terminated},{"exitCode",exitCode}});
 }
 bool resources=startupReleased;resources=view.release()&&resources;resources=close(mapping)&&resources;resources=close(nul)&&resources;resources=close(root.thread)&&resources;resources=close(root.process)&&resources;
 if(exe)resources=releaseFile(*exe)&&resources;if(dll)resources=dll->release()&&resources;
 if(!collectionEstablished){
  b=rev6::emptyObservation("unavailable");b["profile"]={{"id",profileId},{"apis",Json::array({rev6::apis[0],rev6::apis[1],rev6::apis[2],rev6::apis[3]})}};
  send(progress,"prelaunch_cleanup",{{"hostPreflightResourcesReleased",resources},{"collectionEstablished",false}});
  rev6::projectReport(out,{rev6::Request::Entry::run},b,true,facts);return out;
 }
 b["cleanup"]={{"status",targetExited&&resources?"confirmed":"unconfirmed"},{"targetExited",targetExited},{"resourcesReleased",resources}};
 b["status"]=windowGood&&targetExited&&resources?"complete":!b["events"].empty()?"partial":"failed";
 if(!b["window"].is_null())b["window"]["integrity"]=b["status"]=="complete"?"complete":"incomplete";
 send(progress,"cleanup",{{"session",b["session"]},{"targetExited",targetExited},{"resourcesReleased",resources},{"status",b["status"]}});
 rev6::projectReport(out,{rev6::Request::Entry::run},b,true,facts);return out;
}
}
