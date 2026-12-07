#include "m1_run.h"
#include "m1_instrumentation_asset.h"
#include "runtime.h"
#include "m1_build_identity.h"
#include "m1_dll_identity.h"
#include "m1_x86_identity.h"
#include <detours.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <map>
#include <memory>
#include <set>
#include <sstream>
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
struct RawEvent {Slot slot;std::string receivedAt;};
struct RawRegEvent {RegSlot slot;std::string receivedAt;};
struct ModuleSpan {std::uint64_t start=0,end=0,loadQpc=0;bool fromLdr=false;std::string name,path,evidenceId;};
void identity(LaunchPolicy& root,File& file,bool isX86,bool allowExited=false){
 if(GetProcessId(root.process.h)!=root.pid||creationOf(root.process.h)!=root.creation)throw Error(7,"TARGET_IDENTITY_MISMATCH","behavioralObservation","Retained tuple mismatch");
 if(allowExited&&WaitForSingleObject(root.process.h,0)==WAIT_OBJECT_0){file.check();return;}
 wchar_t path[32768]{};DWORD n=32768;if(!QueryFullProcessImageNameW(root.process.h,0,path,&n))throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Cannot query image",GetLastError());
 File image(std::wstring(path,n));BY_HANDLE_FILE_INFORMATION info{};if(!GetFileInformationByHandle(image.handle.h,&info))throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Cannot query image file",GetLastError());
 if(_wcsicmp(image.path.c_str(),file.path.c_str())||info.dwVolumeSerialNumber!=file.initial.dwVolumeSerialNumber||info.nFileIndexHigh!=file.initial.nFileIndexHigh||info.nFileIndexLow!=file.initial.nFileIndexLow||image.hash()!=file.hash())throw Error(7,"TARGET_IDENTITY_MISMATCH","behavioralObservation","Image file identity/hash mismatch");
 USHORT process=0,native=0;
 if(!IsWow64Process2(root.process.h,&process,&native))throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Cannot query process architecture",GetLastError());
 if(isX86){if(process!=IMAGE_FILE_MACHINE_I386)throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Retained process is not verified WoW64 x86");}
 else{if(process!=IMAGE_FILE_MACHINE_UNKNOWN||native!=IMAGE_FILE_MACHINE_AMD64)throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Retained process is not verified x64");}
 file.check();
}
std::wstring siblingPath(const wchar_t* name){wchar_t p[32768]{};DWORD n=GetModuleFileNameW(nullptr,p,32768);if(!n||n>=32768)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot locate Analyzer");return (fs::path(std::wstring(p,n)).parent_path()/name).wstring();}
void send(const Progress& progress,const char* phase,const Json& fields=Json::object()){if(progress){Json x=fields;x["phase"]=phase;progress(x);}}
std::map<std::string,std::vector<ModuleSpan>> buildModuleSpansByProcess(const Json& report,const Json& moduleLoads){
 std::map<std::string,std::vector<ModuleSpan>> byProc;
 if(report.contains("runtimeObservation")&&report["runtimeObservation"].contains("modules")){
  for(const auto& m:report["runtimeObservation"]["modules"]){
   const auto pid=m.value("processId","");if(pid.empty())continue;
   try{
    const auto base=std::stoull(m.at("baseAddress").get<std::string>(),nullptr,16);
    const auto size=m.at("size").get<std::uint64_t>();
    if(!size||base>UINT64_MAX-size)continue;
    const auto end=base+size;
    auto& spans=byProc[pid];
    bool dup=std::any_of(spans.begin(),spans.end(),[&](const ModuleSpan& s){return !s.fromLdr&&s.start==base&&s.end==end;});
    if(!dup)spans.push_back({base,end,0,false,m.at("name").get<std::string>(),m.at("path").get<std::string>(),m.at("evidenceId").get<std::string>()});
   }catch(...){}
  }
 }
 if(moduleLoads.is_array()){
  for(const auto& m:moduleLoads){
   const auto pid=m.value("processId","");if(pid.empty())continue;
   try{
    const auto base=std::stoull(m.at("baseAddress").get<std::string>(),nullptr,16);
    const auto size=m.at("size").get<std::uint64_t>();
    const auto lqpc=std::stoull(m.at("qpcTicks").get<std::string>());
    if(!size||base>UINT64_MAX-size)continue;
    const auto end=base+size;
    byProc[pid].push_back({base,end,lqpc,true,m.at("name").get<std::string>(),m.at("path").get<std::string>(),m.at("evidenceId").get<std::string>()});
   }catch(...){}
  }
 }
 for(auto& [k,spans]:byProc)std::sort(spans.begin(),spans.end(),[](const ModuleSpan& a,const ModuleSpan& b){return a.start<b.start;});
 return byProc;
}
Json resolveCaller(bool hasAddr,std::uint64_t addr,std::uint64_t eventQpc,const std::map<std::string,std::vector<ModuleSpan>>& byProc,const std::string& processId){
 if(!hasAddr||addr==0)return rev11::unresolvedCaller("RETURN_ADDRESS_UNAVAILABLE");
 auto it=byProc.find(processId);
 if(it==byProc.end()||it->second.empty())return rev11::unresolvedCaller("MODULE_SNAPSHOT_UNAVAILABLE");
 const ModuleSpan* bestRt=nullptr;
 const ModuleSpan* bestLdr=nullptr;
 for(const auto& sp:it->second){
  if(addr>=sp.start&&addr<sp.end){
   if(!sp.fromLdr){
    if(!bestRt)bestRt=&sp;
   }else if(sp.loadQpc<=eventQpc){
    if(!bestLdr||sp.loadQpc>=bestLdr->loadQpc)bestLdr=&sp;
   }
  }
 }
 // Prefer Toolhelp runtime snapshot match when unambiguous; fall back to LDR history (handles ephemeral unloaded DLLs).
 const ModuleSpan* chosen=bestRt?bestRt:bestLdr;
 if(!chosen){
  // Also allow LDR match even if loadQpc slightly trails/equals due to clock ordering
  for(const auto& sp:it->second){
   if(sp.fromLdr&&addr>=sp.start&&addr<sp.end){chosen=&sp;break;}
  }
 }
 if(chosen){
  return {{"status","resolved"},{"name",chosen->name},{"path",chosen->path},{"moduleEvidenceId",chosen->evidenceId},{"reason",nullptr}};
 }
 return rev11::unresolvedCaller("ADDRESS_NOT_IN_OBSERVED_MODULES");
}
std::string formatRegKeyPath(BYTE category,const char* subPath){
 std::string base=category==regCatTimeZoneInfo?"HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation":"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones";
 if(subPath&&subPath[0]){base+="\\";base+=subPath;}
 return base;
}
std::vector<DWORD> collectActiveChildPids(const Shared* s){
 std::vector<DWORD> pids;
 if(!s)return pids;
 const LONG pc=read32(const_cast<volatile LONG*>(&s->processCount));
 const DWORD pCount=pc>0?(static_cast<DWORD>(pc)<maxTrackedProcesses?static_cast<DWORD>(pc):maxTrackedProcesses):1;
 for(DWORD i=1;i<pCount;++i){
  const auto& pr=s->processes[i];
  if(pr.pid&&pr.creation&&read32(const_cast<volatile LONG*>(&pr.exited))==0)pids.push_back(pr.pid);
 }
 return pids;
}
void injectX86ViaHelper(const std::wstring& helperPath,HANDLE targetProcess,const Payload& payload,const std::string& dllAscii){
 SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
 Handle pMap(CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,sizeof(Payload),nullptr));
 if(pMap.h==INVALID_HANDLE_VALUE)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot create x86 payload mapping",GetLastError());
 void* pv=MapViewOfFile(pMap.h,FILE_MAP_ALL_ACCESS,0,0,sizeof(Payload));
 if(!pv)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot map x86 payload",GetLastError());
 std::memcpy(pv,&payload,sizeof(Payload));UnmapViewOfFile(pv);
 HANDLE inhProc=INVALID_HANDLE_VALUE;
 if(!DuplicateHandle(GetCurrentProcess(),targetProcess,GetCurrentProcess(),&inhProc,0,TRUE,DUPLICATE_SAME_ACCESS))
  throw Error(8,"BEHAVIORAL_PAYLOAD_FAILED","behavioralObservation","Cannot duplicate target handle for x86 helper",GetLastError());
 Handle inhProcGuard(inhProc);
 HANDLE inheritList[2]={inhProc,pMap.h};
 Attributes attr;SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,1,0,&bytes);
 if(!bytes||bytes>65536)throw Error(5,"INTERNAL_ERROR","behavioralObservation","x86 helper attribute budget");
 attr.bytes.resize(bytes);attr.list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr.bytes.data());
 if(!InitializeProcThreadAttributeList(attr.list,1,0,&bytes)||!UpdateProcThreadAttribute(attr.list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inheritList,sizeof(inheritList),nullptr,nullptr))
  throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot isolate x86 helper handles",GetLastError());
 STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=attr.list;
 std::wostringstream cmdStream;
 cmdStream<<quoteArgument(helperPath)<<L" "<<std::hex<<reinterpret_cast<std::uintptr_t>(inhProc)<<L" "<<reinterpret_cast<std::uintptr_t>(pMap.h)<<L" "<<quoteArgument(wide(dllAscii));
 std::wstring cmd=cmdStream.str();
 PROCESS_INFORMATION pi{};
 if(!CreateProcessW(helperPath.c_str(),cmd.data(),nullptr,nullptr,TRUE,EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW,nullptr,nullptr,&si.StartupInfo,&pi))
  throw Error(8,"BEHAVIORAL_LAUNCH_FAILED","behavioralObservation","Cannot launch x86 Detours injector",GetLastError());
 Handle hp(pi.hProcess),ht(pi.hThread);
 DWORD wait=WaitForSingleObject(hp.h,5000);
 DWORD code=ERROR_TIMEOUT;
 if(wait==WAIT_OBJECT_0)GetExitCodeProcess(hp.h,&code);else TerminateProcess(hp.h,1);
 if(wait!=WAIT_OBJECT_0||code!=0)throw Error(8,"BEHAVIORAL_PAYLOAD_FAILED","behavioralObservation","x86 Detours injector failed",code);
}
}
Result run(const Options& options,const std::function<bool()>& cancelled,const Progress& progress){
 auto out=analyze(options.exe);rev11::ExitFacts facts;
 if(out.exitCode){rev11::projectReport(out,{rev11::Request::Entry::run},rev11::emptyObservation("unavailable"),true);return out;}
 auto b=rev11::emptyObservation("unavailable");bool collectionEstablished=false;
 LaunchPolicy root;Handle mapping,nul,job;View view;std::unique_ptr<File> exe;std::unique_ptr<InstrumentationAsset> dll,x86Dll,x86Injector;
 bool isX86=false;
 std::string x86DllAscii;
 bool startupReleased=true,identityVerified=false,ready=false,opened=false,startupCovered=false,quiescent=false,drained=false,unknownLoss=false,regUnknownLoss=false,windowGood=false,targetExited=false,jobObjectBound=false,limitHit=false,regLimitHit=false,userStopped=false;
 std::string closeReason="not_opened";
 std::uint64_t openedQpc=0,closedQpc=0,previous=0,discarded=0,regPrevious=0,regDiscarded=0;DWORD detoursError=0;
 std::vector<RawEvent> captured;
 std::vector<RawRegEvent> capturedReg;
 try{
  exe=std::make_unique<File>(options.exe);if(exe->hash()!=out.report["application"]["sha256"].get<std::string>())throw Error(7,"TARGET_IDENTITY_MISMATCH","behavioralObservation","Preflight EXE changed");
  const auto& pe=out.report["staticAnalysis"]["pe"];
  if(pe["isDll"]!=false)throw Error(7,"ARCHITECTURE_UNSUPPORTED","behavioralObservation","Analyzer run admits EXE targets only");
  if(pe["machine"]==IMAGE_FILE_MACHINE_AMD64&&pe["format"]=="PE32+"){isX86=false;}
  else if(pe["machine"]==IMAGE_FILE_MACHINE_I386&&pe["format"]=="PE32"){isX86=true;}
  else throw Error(7,"ARCHITECTURE_UNSUPPORTED","behavioralObservation","Analyzer run admits native x64 and WoW64 x86 EXEs only");

  std::string activeDllSha;
  if(isX86){
#if M1_X86_AVAILABLE
   dll=std::make_unique<InstrumentationAsset>(siblingPath(L"analyzer-m1-instrumentation-x86.dll"),M1_X86_DLL_SHA256,M1_X86_DLL_BYTES,"analyzer-m1-instrumentation-x86.dll");
   x86Injector=std::make_unique<InstrumentationAsset>(siblingPath(L"analyzer-m1-injector-x86.exe"),M1_X86_INJECTOR_SHA256,M1_X86_INJECTOR_BYTES,"analyzer-m1-injector-x86.exe");
   activeDllSha=M1_X86_DLL_SHA256;
#else
   throw Error(7,"ARCHITECTURE_UNSUPPORTED","behavioralObservation","x86 behavioral sidecar not built in this distribution");
#endif
  }else{
   dll=std::make_unique<InstrumentationAsset>(siblingPath(L"analyzer-m1-instrumentation.dll"),M1_DLL_SHA256,M1_DLL_BYTES,"analyzer-m1-instrumentation.dll");
   activeDllSha=M1_DLL_SHA256;
   if(options.propagateCrossArch){
#if M1_X86_AVAILABLE
    x86Dll=std::make_unique<InstrumentationAsset>(siblingPath(L"analyzer-m1-instrumentation-x86.dll"),M1_X86_DLL_SHA256,M1_X86_DLL_BYTES,"analyzer-m1-instrumentation-x86.dll");
    x86Injector=std::make_unique<InstrumentationAsset>(siblingPath(L"analyzer-m1-injector-x86.exe"),M1_X86_INJECTOR_SHA256,M1_X86_INJECTOR_BYTES,"analyzer-m1-injector-x86.exe");
    x86DllAscii=utf8(x86Dll->path);
    for(unsigned char c:x86DllAscii)if(c>127)throw Error(3,"INPUT_UNSUPPORTED","behavioralObservation","x86 Detours DLL path must be ASCII");
#else
    diagnostic(out.report,"X86_SIDECAR_UNAVAILABLE","warning","behavioralObservation","--propagate-cross-arch requested but x86 sidecar is not built; falling back to fail-open on x86 children");
#endif
   }
  }
  const auto dllName=utf8(dll->path);if(dll->path.size()>=1024)throw Error(3,"INPUT_UNSUPPORTED","behavioralObservation","Instrumentation path exceeds bound");for(unsigned char c:dllName)if(c>127)throw Error(3,"INPUT_UNSUPPORTED","behavioralObservation","Detours DLL path must be ASCII");
  BYTE nonce[16]{};if(BCryptGenRandom(nullptr,nonce,16,BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)throw Error(5,"RANDOM_FAILURE","behavioralObservation","Nonce unavailable");
  std::string hex;for(BYTE c:nonce){hex+="0123456789abcdef"[c>>4];hex+="0123456789abcdef"[c&15];}
  const std::string archStr=isX86?"x86":"x64";
  b["session"]="behavior:"+hex;b["backend"]=rev11::backendDescriptor(M1_BUILD_ID,activeDllSha,archStr);collectionEstablished=true;b["status"]="failed";
  b["extendedApis"]={{"requested",options.extendedRuntimeApis},{"attachedApis",Json::array()}};
  b["tzEnvPresent"]=false;
  b["moduleLoads"]=Json::array();
  b["childPropagation"]={{"requested",options.propagateChildren},{"maxProcesses",rev11::maxProcesses},{"attempted",0},{"succeeded",0},{"skipped",0},{"skipReasons",{{"cig",0},{"crossArch",0},{"tableFull",0},{"other",0}}}};
  b["registryFindings"]={{"requested",options.traceRegistry},{"status",options.traceRegistry?"unknown":"not_requested"},{"observedKeys",Json::array()},{"evidenceIds",Json::array()}};
  b["cleanup"]={{"status","unconfirmed"},{"targetExited",false},{"resourcesReleased",false},{"jobObjectBound",false}};
  HANDLE raw=CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_READWRITE,0,mappingBytes,nullptr);if(!raw)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot create bounded mapping",GetLastError());mapping=Handle(raw);
  view.s=static_cast<Shared*>(MapViewOfFile(mapping.h,FILE_MAP_ALL_ACCESS,0,0,mappingBytes));if(!view.s)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot map bounded view",GetLastError());
  auto* s=view.s;s->magic=magic;s->version=version;memcpy(s->nonce,nonce,16);memcpy(s->buildId,M1_BUILD_ID,sizeof(M1_BUILD_ID));memcpy(s->profile,profileId,sizeof(profileId));s->window=1;
  s->expectedArch=isX86?IMAGE_FILE_MACHINE_I386:IMAGE_FILE_MACHINE_AMD64;
  DWORD payloadFlags=0;
  if(options.captureFromStartup)payloadFlags|=payloadFlagOpenOnReady;
  if(options.traceRegistry)payloadFlags|=payloadFlagTraceRegistry;
  if(options.propagateChildren)payloadFlags|=payloadFlagPropagateChildren;
  if(options.propagateCrossArch&&x86Dll&&x86Injector)payloadFlags|=payloadFlagPropagateCrossArch;
  if(options.extendedRuntimeApis)payloadFlags|=payloadFlagExtendedRuntime;
  s->flags=payloadFlags;
  b["window"]={{"id",b["session"].get<std::string>()+":window:1"},{"ready",false},{"gate","not_opened"},{"openedQpc",nullptr},{"closedQpc",nullptr},{"inflight",0},{"quiescence","unconfirmed"},{"drain","unconfirmed"},{"counterConsistency",false},{"integrity","incomplete"},{"startupCovered",false},{"closeReason","not_opened"}};
  HANDLE rawJob=CreateJobObjectW(nullptr,nullptr);
  if(rawJob){
   JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};jeli.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
   if(SetInformationJobObject(rawJob,JobObjectExtendedLimitInformation,&jeli,sizeof(jeli)))job=Handle(rawJob);else CloseHandle(rawJob);
  }
  SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE nr=CreateFileW(L"NUL",GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,nullptr);if(nr==INVALID_HANDLE_VALUE)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot isolate target streams",GetLastError());nul=Handle(nr);
  Attributes attr;SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,1,0,&bytes);if(!bytes||bytes>65536)throw Error(5,"INTERNAL_ERROR","behavioralObservation","Attribute budget");attr.bytes.resize(bytes);attr.list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr.bytes.data());
  if(!InitializeProcThreadAttributeList(attr.list,1,0,&bytes)||!UpdateProcThreadAttribute(attr.list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,&nr,sizeof(nr),nullptr,nullptr))throw Error(5,"INTERNAL_ERROR","behavioralObservation","Cannot isolate inherited handles",GetLastError());
  STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;si.StartupInfo.hStdInput=si.StartupInfo.hStdOutput=si.StartupInfo.hStdError=nr;si.lpAttributeList=attr.list;
  root.application=exe->path;root.command=quoteArgument(exe->path);for(auto& a:options.arguments)root.command+=L" "+quoteArgument(a);root.cwd=fs::path(exe->path).parent_path().wstring();root.flags=CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT;root.startup=&si.StartupInfo;
  auto command=root.command;PROCESS_INFORMATION pi{};current=&root;
  BOOL launched=FALSE;
  if(!isX86){
   launched=DetourCreateProcessWithDllExW(root.application.c_str(),command.data(),nullptr,nullptr,TRUE,root.flags,nullptr,root.cwd.c_str(),&si.StartupInfo,&pi,dllName.c_str(),createOne);
   detoursError=GetLastError();
  }else{
   launched=createOne(root.application.c_str(),command.data(),nullptr,nullptr,TRUE,root.flags,nullptr,root.cwd.c_str(),&si.StartupInfo,&pi);
   detoursError=GetLastError();
  }
  current=nullptr;
  send(progress,"launch",{{"result",launched!=FALSE},{"architecture",archStr},{"requests",root.requests},{"helperRejected",root.helperRejected},{"rootWin32Error",root.rootWin32Error},{"ownershipError",root.ownershipError},{"detoursFinalError",launched?Json(nullptr):Json(detoursError)},{"pid",root.pid},{"creationTimeTicks",std::to_string(root.creation)},{"suspended",launched!=FALSE},{"retainedIndependentHandles",root.process.h!=INVALID_HANDLE_VALUE&&root.thread.h!=INVALID_HANDLE_VALUE}});
  if(launched){CloseHandle(pi.hThread);CloseHandle(pi.hProcess);}startupReleased=close(nul);DeleteProcThreadAttributeList(attr.list);attr.list=nullptr;
  if(!launched){closeReason="failed";throw Error(8,"BEHAVIORAL_LAUNCH_FAILED","behavioralObservation","Target launch failed",detoursError);}
  identity(root,*exe,isX86);identityVerified=true;
  s->expectedPid=root.pid;s->creation=root.creation;
  s->processes[0].pid=root.pid;s->processes[0].parentPid=0;s->processes[0].creation=root.creation;s->processes[0].arch=s->expectedArch;
  InterlockedExchange(&s->processCount,1);
  if(job.h!=INVALID_HANDLE_VALUE){
   jobObjectBound=AssignProcessToJobObject(job.h,root.process.h)!=FALSE;
   if(!jobObjectBound)diagnostic(out.report,"JOB_OBJECT_UNBOUND","warning","behavioralObservation","Cannot bind root process to Job Object; falling back to retained handle cleanup",GetLastError());
  }
  b["process"]={{"processId","p:"+std::to_string(root.pid)+":"+std::to_string(root.creation)},{"pid",root.pid},{"creationTimeTicks",std::to_string(root.creation)},{"architecture",archStr},{"imagePath",out.report["application"]["path"]},{"applicationSha256",out.report["application"]["sha256"]},{"processEvidenceId",""}};
  b["process"]["processEvidenceId"]=rev11::processEvidence(b,b["process"])["id"];
  HANDLE targetMap=nullptr;if(!DuplicateHandle(GetCurrentProcess(),mapping.h,root.process.h,&targetMap,0,FALSE,DUPLICATE_SAME_ACCESS)){closeReason="failed";throw Error(8,"BEHAVIORAL_PAYLOAD_FAILED","behavioralObservation","Mapping duplication failed",GetLastError());}
  Payload payload{};payload.magic=magic;payload.version=version;payload.mappingHandle=reinterpret_cast<std::uintptr_t>(targetMap);memcpy(payload.nonce,nonce,16);payload.pid=root.pid;payload.flags=payloadFlags;payload.creation=root.creation;memcpy(payload.buildId,M1_BUILD_ID,sizeof(M1_BUILD_ID));memcpy(payload.profile,profileId,sizeof(profileId));wcscpy_s(payload.dllPath,dll->path.c_str());
  if(!isX86){
   if(!DetourCopyPayloadToProcess(root.process.h,payloadGuid,&payload,sizeof(payload))){closeReason="failed";throw Error(8,"BEHAVIORAL_PAYLOAD_FAILED","behavioralObservation","Payload copy failed",GetLastError());}
  }else{
   injectX86ViaHelper(x86Injector->path,root.process.h,payload,dllName);
  }
  const DWORD suspendCount=ResumeThread(root.thread.h);send(progress,"resumed",{{"pid",root.pid},{"architecture",archStr},{"previousSuspendCount",suspendCount},{"payloadCopied",true},{"captureFromStartup",options.captureFromStartup},{"traceRegistry",options.traceRegistry},{"propagateChildren",options.propagateChildren}});
  if(suspendCount!=1){closeReason="failed";throw Error(8,"BEHAVIORAL_RESUME_FAILED","behavioralObservation","Unexpected suspend count",GetLastError());}
  const auto readyStart=GetTickCount64();
  while(read32(&s->ready)==0&&GetTickCount64()-readyStart<5000&&WaitForSingleObject(root.process.h,0)==WAIT_TIMEOUT&&!cancelled()){
   if(GetTickCount64()-readyStart<20)SwitchToThread();else Sleep(1);
  }
  const DWORD expectedRegMask=options.traceRegistry?allRegApisMask:0;
  ready=read32(&s->ready)==1&&s->hookError==0&&(s->hookedApiMask&requiredCoreApisMask)==requiredCoreApisMask&&s->hookedRegMask==expectedRegMask&&s->readyPid==root.pid&&s->readyCreation==root.creation&&!memcmp(s->readyNonce,nonce,16)&&!strcmp(s->readyBuild,M1_BUILD_ID)&&!strcmp(s->readyProfile,profileId);
  if(!ready){closeReason="failed";throw Error(8,"BEHAVIORAL_READY_FAILED","behavioralObservation","READY missing, incomplete hook mask, or identity mismatch");}
  Result staticBaseline;
  if(options.captureFromStartup){
   if(options.propagateChildren)staticBaseline=out;
   // Snapshot root immediately before disk SHA-256 re-check so fast-exiting detached launchers (N05) are captured reliably.
   out=observeWithStatic({root.pid,exe->path,L"",1,0},std::move(out));
   if(out.exitCode&&WaitForSingleObject(root.process.h,0)!=WAIT_OBJECT_0)throw Error(out.exitCode,"OBSERVER_FAILED","behavioralObservation","Observer snapshot incomplete");
   if(out.exitCode)facts.observe=true;
  }
  identity(root,*exe,isX86,options.captureFromStartup);b["window"]["ready"]=true;
  {
   Json attachedCore=Json::array();
   for(DWORD ci=0;ci<coreApiCount;++ci)if((s->hookedApiMask&(1u<<ci))!=0)attachedCore.push_back(rev11::coreApis[ci]);
   b["attachedCoreApis"]=attachedCore;
  }
  if(options.extendedRuntimeApis){
   Json attached=Json::array();
   for(DWORD ei=0;ei<extApiCount;++ei)if((s->hookedExtApiMask&(1u<<ei))!=0)attached.push_back(rev11::extendedApis[ei]);
   b["extendedApis"]["attachedApis"]=attached;
  }
  send(progress,"ready",{{"session",b["session"]},{"pid",root.pid},{"architecture",archStr},{"creationTimeTicks",std::to_string(root.creation)},{"profile",profileId},{"buildId",M1_BUILD_ID},{"startupOpened",read32(&s->startupOpened)==1},{"extendedApis",b["extendedApis"]["attachedApis"]}});

  auto serviceCrossArchRelay=[&](){
   if(isX86||!options.propagateCrossArch||!x86Dll||!x86Injector)return;
   if(read32(&s->crossArchReq.state)!=1)return;
   const DWORD cPid=s->crossArchReq.childPid;
   const DWORD pPid=s->crossArchReq.parentPid;
   const std::uint64_t cCreation=s->crossArchReq.childCreation;
   bool ok=false;
   HANDLE rawChild=OpenProcess(PROCESS_VM_OPERATION|PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_QUERY_INFORMATION|PROCESS_DUP_HANDLE|SYNCHRONIZE,FALSE,cPid);
   if(rawChild){
    Handle cProc(rawChild);
    FILETIME fc{},fx{},fk{},fu{};
    USHORT pm=0,nm=0;
    if(GetProcessTimes(cProc.h,&fc,&fx,&fk,&fu)&&((std::uint64_t(fc.dwHighDateTime)<<32)|fc.dwLowDateTime)==cCreation&&IsWow64Process2(cProc.h,&pm,&nm)&&pm==IMAGE_FILE_MACHINE_I386){
     const LONG idx=InterlockedIncrement(&s->processCount)-1;
     if(idx>=1&&static_cast<DWORD>(idx)<maxTrackedProcesses){
      HANDLE cMap=nullptr;
      if(DuplicateHandle(GetCurrentProcess(),mapping.h,cProc.h,&cMap,0,FALSE,DUPLICATE_SAME_ACCESS)){
       Payload cp{};cp.magic=magic;cp.version=version;cp.mappingHandle=reinterpret_cast<std::uintptr_t>(cMap);memcpy(cp.nonce,nonce,16);
       cp.pid=cPid;cp.flags=payloadFlags|payloadFlagOpenOnReady;cp.creation=cCreation;
       memcpy(cp.buildId,M1_BUILD_ID,sizeof(M1_BUILD_ID));memcpy(cp.profile,profileId,sizeof(profileId));
       wcscpy_s(cp.dllPath,x86Dll->path.c_str());
       auto& rec=s->processes[idx];
       rec.pid=cPid;rec.parentPid=pPid;rec.creation=cCreation;rec.arch=IMAGE_FILE_MACHINE_I386;
       rec.hookError=0;rec.hookedApiMask=0;rec.hookedRegMask=0;rec.hookedExtApiMask=0;rec.startupOpened=0;
       InterlockedExchange(&rec.exited,0);InterlockedExchange(&rec.tzEnvPresent,0);InterlockedExchange(&rec.ready,0);
       try{
        injectX86ViaHelper(x86Injector->path,cProc.h,cp,x86DllAscii);
        ok=true;
       }catch(...){
        rec.pid=0;rec.creation=0;
       }
      }
     }
    }
   }
   InterlockedExchange(&s->crossArchReq.state,ok?2:3);
  };

  std::uint64_t drainDeadline=UINT64_MAX;
  auto consume=[&](){
   serviceCrossArchRelay();
   for(unsigned round=0;round<8;++round){
    if(GetTickCount64()>=drainDeadline)break;
    std::array<Slot,32> batch{};unsigned n=0;
    if(tryLock(&s->lock)){
     while(n<batch.size()&&s->count>0){
      batch[n++]=s->slots[s->tail];s->tail=(s->tail+1)%queueSlots;--s->count;atomicInc64(&s->consumed);
     }
     unlock(&s->lock);
    }
    if(n){
     const auto ts=now();
     for(unsigned i=0;i<n;++i){
      const auto& e=batch[i];
      if(!validSlot(e,*s,previous,openedQpc)){unknownLoss=true;++discarded;continue;}
      previous=e.sequence;
      if(captured.size()>=options.maxEvents){++discarded;if(!limitHit){limitHit=true;InterlockedExchange(&s->gate,0);}continue;}
      captured.push_back({e,ts});
      if(captured.size()>=options.maxEvents&&!limitHit){limitHit=true;InterlockedExchange(&s->gate,0);}
     }
    }
    unsigned rn=0;
    if(options.traceRegistry){
     std::array<RegSlot,32> rbatch{};
     if(tryLock(&s->regLock)){
      while(rn<rbatch.size()&&s->regCount>0){
       rbatch[rn++]=s->regSlots[s->regTail];s->regTail=(s->regTail+1)%regQueueSlots;--s->regCount;atomicInc64(&s->regConsumed);
      }
      unlock(&s->regLock);
     }
     if(rn){
      const auto ts=now();
      for(unsigned i=0;i<rn;++i){
       const auto& e=rbatch[i];
       if(!validRegSlot(e,*s,regPrevious,openedQpc)){regUnknownLoss=true;++regDiscarded;continue;}
       regPrevious=e.sequence;
       if(capturedReg.size()>=rev11::maxRegEvents){++regDiscarded;if(!regLimitHit){regLimitHit=true;InterlockedExchange(&s->gate,0);}continue;}
       capturedReg.push_back({e,ts});
       if(capturedReg.size()>=rev11::maxRegEvents&&!regLimitHit){regLimitHit=true;InterlockedExchange(&s->gate,0);}
      }
     }
    }
    if(!n&&!rn)break;
   }
  };

  if(options.captureFromStartup){
   const auto dllQpc=read64(&s->dllOpenedQpc);
   if(read32(&s->startupOpened)!=1||dllQpc<=0){closeReason="failed";throw Error(8,"BEHAVIORAL_STARTUP_OPEN_FAILED","behavioralObservation","Startup capture requested but DLL did not open gate on READY");}
   openedQpc=static_cast<std::uint64_t>(dllQpc);opened=true;startupCovered=true;
   b["window"]["openedQpc"]=std::to_string(openedQpc);b["window"]["gate"]="open";b["window"]["startupCovered"]=true;
   send(progress,"open",{{"session",b["session"]},{"pid",root.pid},{"qpc",std::to_string(openedQpc)},{"startupCovered",true}});
   consume();
  }else{
   out=observeWithStatic({root.pid,exe->path,L"",1,0},std::move(out));if(out.exitCode)throw Error(out.exitCode,"OBSERVER_FAILED","behavioralObservation","Observer snapshot incomplete");
   identity(root,*exe,isX86);openedQpc=qpc();opened=true;startupCovered=false;
   b["window"]["openedQpc"]=std::to_string(openedQpc);b["window"]["gate"]="open";b["window"]["startupCovered"]=false;
   InterlockedExchange(&s->gate,1);
   send(progress,"open",{{"session",b["session"]},{"pid",root.pid},{"qpc",std::to_string(openedQpc)},{"startupCovered",false}});
  }
  if(options.interactive)send(progress,"interactive_ready",{{"session",b["session"]},{"durationLimitMs",options.durationMs},{"message","Interactive window open; press Ctrl+C to finish observation cleanly."}});

  auto start=GetTickCount64();
  bool targetGone=false;
  LONG lastProcCount=(out.exitCode!=0&&options.propagateChildren)?1:read32(&s->processCount);
  while(true){
   consume();
   const LONG curProcCount=read32(&s->processCount);
   if(curProcCount>lastProcCount){
    lastProcCount=curProcCount;
    const auto activeChildren=collectActiveChildPids(s);
    if(out.exitCode==0){
     appendRuntimeCycle(out,root.pid,activeChildren);
    }else if(options.propagateChildren&&!staticBaseline.report.is_null()){
     // Fallback: root launcher exited before initial snapshot; snapshot a surviving same-image child (N05).
     for(DWORD cpid:activeChildren){
      Result copy=staticBaseline;
      auto snap=observeWithStatic({cpid,L"",L"",1,0},std::move(copy));
      if(snap.exitCode==0){
       out=std::move(snap);
       facts.observe=false;
       break;
      }
     }
    }
   }
   if(limitHit||regLimitHit){closeReason="event_limit_reached";break;}
   if(cancelled()){
    if(options.interactive){userStopped=true;closeReason="user_stop";}
    else closeReason="cancelled";
    break;
   }
   if(WaitForSingleObject(root.process.h,0)==WAIT_OBJECT_0){
    if(options.propagateChildren&&jobObjectBound){
     JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct{};
     if(!QueryInformationJobObject(job.h,JobObjectBasicAccountingInformation,&acct,sizeof(acct),nullptr)||acct.ActiveProcesses==0){
      targetGone=true;closeReason="target_exited";break;
     }
    }else{
     targetGone=true;closeReason="target_exited";break;
    }
   }
   if(GetTickCount64()-start>=options.durationMs){closeReason="duration_elapsed";break;}
   Sleep(1);
  }
  if(!targetGone&&out.exitCode==0)appendRuntimeCycle(out,root.pid,collectActiveChildPids(s));
  InterlockedExchange(&s->gate,0);auto stop=GetTickCount64();while(read32(&s->inflight)!=0&&GetTickCount64()-stop<500)Sleep(1);
  quiescent=read32(&s->inflight)==0;closedQpc=qpc();b["window"]["gate"]="closed";b["window"]["closedQpc"]=std::to_string(closedQpc);b["window"]["closeReason"]=closeReason;
  if(quiescent){drainDeadline=stop+500;consume();drained=s->count==0&&(!options.traceRegistry||s->regCount==0)&&GetTickCount64()<=drainDeadline;}else{unknownLoss=true;if(options.traceRegistry)regUnknownLoss=true;}

  // Re-read core & extended API masks & TZ presence after window close (captures late-loaded advapi32/ucrtbase / dynamic _putenv_s).
  const LONG pc=read32(&s->processCount);
  const DWORD pCount=pc>0?(static_cast<DWORD>(pc)<maxTrackedProcesses?static_cast<DWORD>(pc):maxTrackedProcesses):1;
  DWORD unionCoreMask=static_cast<DWORD>(read32(reinterpret_cast<volatile LONG*>(&s->hookedApiMask)));
  DWORD unionExtMask=static_cast<DWORD>(read32(reinterpret_cast<volatile LONG*>(&s->hookedExtApiMask)));
  bool tzEnvFound=read32(&s->tzEnvPresent)!=0;
  for(DWORD i=0;i<pCount;++i){
   unionCoreMask|=static_cast<DWORD>(read32(reinterpret_cast<volatile LONG*>(&s->processes[i].hookedApiMask)));
   unionExtMask|=static_cast<DWORD>(read32(reinterpret_cast<volatile LONG*>(&s->processes[i].hookedExtApiMask)));
   if(read32(&s->processes[i].tzEnvPresent)!=0)tzEnvFound=true;
  }
  b["tzEnvPresent"]=tzEnvFound;
  {
   Json attachedCore=Json::array();
   for(DWORD ci=0;ci<coreApiCount;++ci)if((unionCoreMask&(1u<<ci))!=0)attachedCore.push_back(rev11::coreApis[ci]);
   b["attachedCoreApis"]=attachedCore;
  }
  if(options.extendedRuntimeApis){
   Json attached=Json::array();
   for(DWORD ei=0;ei<extApiCount;++ei)if((unionExtMask&(1u<<ei))!=0)attached.push_back(rev11::extendedApis[ei]);
   b["extendedApis"]["attachedApis"]=attached;
  }

  // Build verified tracked processes[] list (root + propagated children)
  std::map<std::string,std::string> rtProcPaths;
  if(out.report.contains("runtimeObservation")&&out.report["runtimeObservation"].contains("processes")){
   for(const auto& rp:out.report["runtimeObservation"]["processes"]){
    if(rp.contains("id")&&rp.contains("path")&&rp["path"].is_string())rtProcPaths[rp["id"].get<std::string>()]=rp["path"].get<std::string>();
   }
  }
  std::map<std::string,Json> procEntries;
  Json rootRec=b["process"];rootRec["parentPid"]=0;rootRec["role"]="root";rootRec["ready"]=true;
  b["processes"].push_back(rootRec);procEntries[rootRec["processId"].get<std::string>()]=rootRec;
  for(DWORD i=1;i<pCount;++i){
   const auto& pr=s->processes[i];
   if(!pr.pid||!pr.creation)continue;
   const std::string pidStr="p:"+std::to_string(pr.pid)+":"+std::to_string(pr.creation);
   if(procEntries.count(pidStr))continue;
   const std::string cArch=pr.arch==IMAGE_FILE_MACHINE_I386?"x86":"x64";
   Json cPath=rtProcPaths.count(pidStr)?Json(rtProcPaths[pidStr]):Json(nullptr);
   Json rec={{"processId",pidStr},{"pid",pr.pid},{"parentPid",pr.parentPid},{"creationTimeTicks",std::to_string(pr.creation)},{"architecture",cArch},{"role","child"},{"imagePath",cPath},{"applicationSha256",nullptr},{"ready",read32(&s->processes[i].ready)==1},{"processEvidenceId",""}};
   rec["processEvidenceId"]=rev11::processEvidence(b,rec)["id"];
   b["processes"].push_back(rec);procEntries[pidStr]=rec;
  }
  const auto skipCig=static_cast<std::uint64_t>(read64(&s->childSkippedByCig));
  const auto skipArch=static_cast<std::uint64_t>(read64(&s->childSkippedByCrossArch));
  const auto skipFull=static_cast<std::uint64_t>(read64(&s->childSkippedByTableFull));
  const auto skipOther=static_cast<std::uint64_t>(read64(&s->childSkippedByOther));
  const auto skipSum=skipCig+skipArch+skipFull+skipOther;
  b["childPropagation"]={{"requested",options.propagateChildren},{"maxProcesses",rev11::maxProcesses},{"attempted",static_cast<std::uint64_t>(read64(&s->childAttempted))},{"succeeded",static_cast<std::uint64_t>(read64(&s->childSucceeded))},{"skipped",skipSum},{"skipReasons",{{"cig",skipCig},{"crossArch",skipArch},{"tableFull",skipFull},{"other",skipOther}}}};
  if(skipCig>0){
   diagnostic(out.report,"CHILD_SKIPPED_CIG_SIGNED_ONLY","warning","behavioralObservation","Skipped unsigned instrumentation DLL injection into Code Integrity Guard (CIG) protected child process(es); child executed normally (fail-open).");
  }

  // Collect LDR module load spans for ephemeral DLL caller attribution & runtime module coverage.
  std::set<std::string> seenToolhelpSpans,seenLdrSpans;
  if(out.report.contains("runtimeObservation")&&out.report["runtimeObservation"].contains("modules")){
   for(const auto& m:out.report["runtimeObservation"]["modules"]){
    seenToolhelpSpans.insert(m.value("processId","")+"|"+lower(m.value("baseAddress",""))+"|"+std::to_string(m.value("size",std::uint64_t(0)))+"|"+lower(m.value("name","")));
   }
  }
  const DWORD spanCount=s->moduleSpanCount<moduleSpanSlots?s->moduleSpanCount:moduleSpanSlots;
  for(DWORD i=0;i<spanCount&&b["moduleLoads"].size()<rev11::maxModuleLoads;++i){
   const auto& ms=s->moduleSpans[i];
   if(!ms.pid||!ms.creation||!ms.baseAddress||!ms.imageSize||!ms.name[0])continue;
   const std::string pidStr="p:"+std::to_string(ms.pid)+":"+std::to_string(ms.creation);
   auto pit=procEntries.find(pidStr);if(pit==procEntries.end())continue;
   std::string nameStr(ms.name,strnlen(ms.name,sizeof(ms.name)));
   std::string pathStr(ms.path,strnlen(ms.path,sizeof(ms.path)));
   if(pathStr.empty())pathStr=nameStr;
   // Validate UTF-8 safety before emitting
   try{wide(nameStr);wide(pathStr);}catch(...){continue;}
   std::ostringstream addrStream;addrStream<<"0x"<<std::hex<<ms.baseAddress;
   const std::string baseHex=addrStream.str();
   const std::string spanKey=pidStr+"|"+baseHex+"|"+std::to_string(ms.imageSize)+"|"+lower(nameStr);
   if(seenToolhelpSpans.count(spanKey)||!seenLdrSpans.insert(spanKey).second)continue;
   const auto& p=pit->second;
   Json ml={{"processId",p["processId"]},{"pid",p["pid"]},{"creationTimeTicks",p["creationTimeTicks"]},{"name",nameStr},{"path",pathStr},{"baseAddress",baseHex},{"size",ms.imageSize},{"qpcTicks",std::to_string(ms.loadQpc)},{"processEvidenceId",p["processEvidenceId"]},{"evidenceId",""}};
   ml["evidenceId"]=rev11::moduleLoadEvidence(b,ml)["id"];
   b["moduleLoads"].push_back(ml);
  }

  const auto spansByProc=buildModuleSpansByProcess(out.report,b["moduleLoads"]);
  for(const auto& item:captured){
   const auto& e=item.slot;
   const std::string pidStr="p:"+std::to_string(e.pid)+":"+std::to_string(e.creation);
   auto pit=procEntries.find(pidStr);if(pit==procEntries.end())continue;
   const auto& p=pit->second;
   Json event={{"eventId",b["session"].get<std::string>()+":event:"+std::to_string(e.sequence)},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},{"processId",p["processId"]},{"pid",p["pid"]},{"creationTimeTicks",p["creationTimeTicks"]},{"architecture",p["architecture"]},{"tid",e.tid},{"sequence",e.sequence},{"qpcTicks",std::to_string(e.qpc)},{"receivedAt",item.receivedAt},{"apiId",e.api},{"api",rev11::allApis[e.api]},{"timezoneArgument",rev11::apiHasTimezoneArgument(e.api)?(e.argument==1?"null":"non_null"):"not_applicable"},{"timezoneContext",rev11::apiHasTimezoneArgument(e.api)&&e.argument==2?"explicit_argument":"system_default_requested"},{"callerModule",resolveCaller((e.flags&slotFlagReturnAddress)!=0,e.returnAddress,e.qpc,spansByProc,pidStr)},{"processEvidenceId",p["processEvidenceId"]},{"evidenceId",""}};
   event["evidenceId"]=rev11::apiEvidence(b,event)["id"];b["events"].push_back(event);
  }
  for(const auto& item:capturedReg){
   const auto& e=item.slot;
   const std::string pidStr="p:"+std::to_string(e.pid)+":"+std::to_string(e.creation);
   auto pit=procEntries.find(pidStr);if(pit==procEntries.end())continue;
   const auto& p=pit->second;
   const std::string cat=e.keyCategory==regCatTimeZoneInfo?"time_zone_information":"time_zones";
   Json valName=(e.flags&regFlagValueName)!=0&&e.valueName[0]?Json(std::string(e.valueName)):Json(nullptr);
   Json event={{"eventId",b["session"].get<std::string>()+":reg:"+std::to_string(e.sequence)},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},{"processId",p["processId"]},{"pid",p["pid"]},{"creationTimeTicks",p["creationTimeTicks"]},{"architecture",p["architecture"]},{"tid",e.tid},{"sequence",e.sequence},{"qpcTicks",std::to_string(e.qpc)},{"receivedAt",item.receivedAt},{"regApiId",e.regApi},{"regApi",rev11::regApis[e.regApi]},{"keyCategory",cat},{"keyPath",formatRegKeyPath(e.keyCategory,e.subPath)},{"valueName",valName},{"callerModule",resolveCaller((e.flags&regFlagReturnAddress)!=0,e.returnAddress,e.qpc,spansByProc,pidStr)},{"processEvidenceId",p["processEvidenceId"]},{"evidenceId",""}};
   event["evidenceId"]=rev11::registryEvidence(b,event)["id"];b["registryEvents"].push_back(event);
  }
  const bool cleanClose=closeReason=="duration_elapsed"||closeReason=="target_exited"||closeReason=="user_stop";
  windowGood=quiescent&&drained&&cleanClose&&(!cancelled()||userStopped);
  for(const auto& event:b["events"])if(std::stoull(event["qpcTicks"].get<std::string>())>closedQpc)windowGood=false;
  for(const auto& event:b["registryEvents"])if(std::stoull(event["qpcTicks"].get<std::string>())>closedQpc)windowGood=false;
  send(progress,"close",{{"session",b["session"]},{"qpc",std::to_string(closedQpc)},{"closeReason",closeReason},{"recordingQuiescence",quiescent},{"drain",drained},{"retained",b["events"].size()},{"registryRetained",b["registryEvents"].size()}});
 }catch(const Error& e){current=nullptr;if(closeReason=="not_opened")closeReason="failed";if(e.exitCode==3||e.exitCode==4||e.exitCode==7)facts.input=e.exitCode;else if(e.exitCode==5)facts.internal=true;else if(e.exitCode==2)facts.argument=true;
  send(progress,"failure",{{"code",e.code},{"nativeError",e.native},{"message",e.what()},{"classification","NOT_ASSUMED"}});
 }catch(const std::exception& e){current=nullptr;if(closeReason=="not_opened")closeReason="failed";facts.internal=true;send(progress,"failure",{{"message",e.what()},{"classification","Analyzer integration defect"}});
 }
 if(view.s){
  auto* s=view.s;InterlockedExchange(&s->gate,0);
  if(opened&&!closedQpc){auto stop=GetTickCount64();while(read32(&s->inflight)!=0&&GetTickCount64()-stop<500)Sleep(1);quiescent=read32(&s->inflight)==0;closedQpc=qpc();b["window"]["gate"]="closed";b["window"]["closedQpc"]=std::to_string(closedQpc);b["window"]["closeReason"]=closeReason;}
  else if(!opened){b["window"]["closeReason"]=closeReason;}
  if(b["processes"].empty()&&!b["process"].is_null()){
   Json rootRec=b["process"];rootRec["parentPid"]=0;rootRec["role"]="root";rootRec["ready"]=ready;
   b["processes"].push_back(rootRec);
  }
  const auto produced=read64(&s->produced),consumed=read64(&s->consumed),queue=read64(&s->queueLoss),contention=read64(&s->contentionLoss),known=read64(&s->droppedKnown);
  const bool counters=produced>=0&&consumed>=0&&queue>=0&&contention>=0&&known==queue+contention&&read64(&s->enqueued)==consumed&&static_cast<std::uint64_t>(consumed)==b["events"].size()+discarded&&produced==consumed+queue+contention;
  b["loss"]={{"produced",static_cast<std::uint64_t>(produced)},{"consumed",static_cast<std::uint64_t>(consumed)},{"retained",b["events"].size()},{"droppedKnown",static_cast<std::uint64_t>(known)+discarded},{"queueLoss",static_cast<std::uint64_t>(queue)},{"contentionLoss",static_cast<std::uint64_t>(contention)},{"discardedKnown",discarded},{"lossUnknown",unknownLoss||!counters}};
  bool regCounters=true;LONG64 regKnown=0;
  if(options.traceRegistry){
   const auto rp=read64(&s->regProduced),rc=read64(&s->regConsumed),rq=read64(&s->regQueueLoss),rt=read64(&s->regContentionLoss);regKnown=read64(&s->regDroppedKnown);
   regCounters=rp>=0&&rc>=0&&rq>=0&&rt>=0&&regKnown==rq+rt&&read64(&s->regEnqueued)==rc&&static_cast<std::uint64_t>(rc)==b["registryEvents"].size()+regDiscarded&&rp==rc+rq+rt;
   b["registryLoss"]={{"produced",static_cast<std::uint64_t>(rp)},{"consumed",static_cast<std::uint64_t>(rc)},{"retained",b["registryEvents"].size()},{"droppedKnown",static_cast<std::uint64_t>(regKnown)+regDiscarded},{"queueLoss",static_cast<std::uint64_t>(rq)},{"contentionLoss",static_cast<std::uint64_t>(rt)},{"discardedKnown",regDiscarded},{"lossUnknown",regUnknownLoss||!regCounters}};
  }
  b["window"]["inflight"]=quiescent?0:static_cast<unsigned>(read32(&s->inflight));b["window"]["quiescence"]=quiescent?"confirmed":"unconfirmed";b["window"]["drain"]=drained?"confirmed":"unconfirmed";b["window"]["counterConsistency"]=counters&&regCounters;b["window"]["startupCovered"]=startupCovered;
  windowGood=windowGood&&identityVerified&&ready&&counters&&regCounters&&known==0&&discarded==0&&regKnown==0&&regDiscarded==0&&!unknownLoss&&!regUnknownLoss;
  send(progress,"window_frozen",{{"session",b["session"]},{"windowGood",windowGood},{"loss",b["loss"]},{"registryLoss",b["registryLoss"]}});
 }
 if(root.process.h!=INVALID_HANDLE_VALUE){
  DWORD wait=WaitForSingleObject(root.process.h,1000);bool terminated=false;
  if(wait==WAIT_TIMEOUT){try{if(exe)identity(root,*exe,isX86);else if(GetProcessId(root.process.h)!=root.pid||creationOf(root.process.h)!=root.creation)throw Error(7,"IDENTITY_UNVERIFIED","behavioralObservation","Cleanup ownership not verified");
    terminated=TerminateProcess(root.process.h,0x40000001)!=FALSE;wait=WaitForSingleObject(root.process.h,2000);
   }catch(const Error&){facts.input=7;}}
  targetExited=wait==WAIT_OBJECT_0;DWORD exitCode=STILL_ACTIVE;if(targetExited)GetExitCodeProcess(root.process.h,&exitCode);
  send(progress,"root_exit",{{"pid",root.pid},{"creationTimeTicks",std::to_string(root.creation)},{"handleSignaled",targetExited},{"terminationRequested",terminated},{"exitCode",exitCode},{"jobObjectBound",jobObjectBound}});
 }
 bool resources=startupReleased;resources=view.release()&&resources;resources=close(mapping)&&resources;resources=close(nul)&&resources;resources=close(root.thread)&&resources;resources=close(root.process)&&resources;resources=close(job)&&resources;
 if(exe)resources=releaseFile(*exe)&&resources;if(dll)resources=dll->release()&&resources;if(x86Dll)resources=x86Dll->release()&&resources;if(x86Injector)resources=x86Injector->release()&&resources;
 if(!collectionEstablished){
  b=rev11::emptyObservation("unavailable");
  send(progress,"prelaunch_cleanup",{{"hostPreflightResourcesReleased",resources},{"collectionEstablished",false}});
  rev11::projectReport(out,{rev11::Request::Entry::run},b,true,facts);return out;
 }
 b["cleanup"]={{"status",targetExited&&resources?"confirmed":"unconfirmed"},{"targetExited",targetExited},{"resourcesReleased",resources},{"jobObjectBound",jobObjectBound}};
 b["status"]=windowGood&&targetExited&&resources?"complete":(!b["events"].empty()||!b["registryEvents"].empty())?"partial":"failed";
 if(!b["window"].is_null())b["window"]["integrity"]=b["status"]=="complete"?"complete":"incomplete";
 send(progress,"cleanup",{{"session",b["session"]},{"targetExited",targetExited},{"resourcesReleased",resources},{"jobObjectBound",jobObjectBound},{"status",b["status"]}});
 rev11::projectReport(out,{rev11::Request::Entry::run},b,true,facts);return out;
}
}
