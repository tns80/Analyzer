#include "runtime.h"
#include <tlhelp32.h>
#include <bcrypt.h>
#include <map>
#include <set>
#include <memory>
#include <algorithm>
#include <sstream>
#include <chrono>
namespace analyzer {
Json RuntimeEvent::json()const{return {{"id",id},{"type",type},{"source","toolhelp_snapshot"},{"sessionId",sessionId},{"cycle",cycle},{"observedAt",observedAt},{"pid",pid},{"processId",processId},{"modulePath",modulePath},{"evidenceId",evidenceId}};}
bool runtimeParent(uint64_t p,uint64_t c){return p!=0&&c!=0&&p<=c;}
std::string runtimeEvidenceId(const Json& fact){return "r:"+sha256(fact.dump());}
std::vector<Json> normalizeRuntimeModules(std::vector<Json> entries){
 std::set<std::string> seen;std::vector<Json> unique;
 for(auto& e:entries){auto key=Json::array({e["pid"],e["processId"],e["cycle"],e["path"],e["name"],e["baseAddress"],e["size"]}).dump();if(seen.insert(key).second)unique.push_back(std::move(e));}
 std::sort(unique.begin(),unique.end(),[](const Json&a,const Json&b){return std::make_pair(a["path"].get<std::string>(),a["baseAddress"].get<std::string>())<std::make_pair(b["path"].get<std::string>(),b["baseAddress"].get<std::string>());});return unique;
}
Json runtimeEmpty(){return {{"backend","toolhelp_snapshot"},{"status","not_run"},{"sessionId",nullptr},{"startedAt",nullptr},{"completedAt",nullptr},{"selection",nullptr},{"cycles",Json::array()},{"processes",Json::array()},{"modules",Json::array()},{"events",Json::array()},{"comparisons",Json::array()},{"limitations",{"SNAPSHOT_NOT_EVENT_HISTORY","SHORT_LIVED_PROCESSES_MAY_BE_MISSED","MODULE_PRESENCE_NOT_API_USAGE","MODULE_ARCHITECTURE_NOT_VERIFIED","PATH_NOT_MEMORY_IMAGE_AUTHENTICATION","TREE_MAY_BE_INCOMPLETE"}}};}
#ifdef ANALYZER_TESTING
RuntimeFaults& runtimeFaults(){static RuntimeFaults v;return v;}
#endif
namespace {
uint64_t ticks(FILETIME f){return (uint64_t(f.dwHighDateTime)<<32)|f.dwLowDateTime;}
bool samePath(const std::wstring& a,const std::wstring& b){return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_EQUAL;}
using Identity=ProcessIdentityLease;
struct Raw {DWORD pid,ppid;std::wstring name;};
std::shared_ptr<Identity> identify(DWORD target){
 HANDLE raw=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,target);
 if(!raw)throw Error(7,GetLastError()==ERROR_ACCESS_DENIED?"ACCESS_DENIED":"NOT_OBSERVED","runtimeObservation","Cannot query selected process",GetLastError());
 auto p=std::make_shared<Identity>();p->handle=Handle(raw);p->pid=target;
 if(WaitForSingleObject(raw,0)==WAIT_OBJECT_0)throw Error(7,"PROCESS_EXITED","runtimeObservation","Process has exited");
 FILETIME c{},e{},k{},u{};if(!GetProcessTimes(raw,&c,&e,&k,&u))throw Error(7,"IDENTITY_UNVERIFIED","runtimeObservation","Cannot obtain process creation time",GetLastError());
 p->created=ticks(c);p->id="p:"+std::to_string(target)+":"+std::to_string(p->created);
 std::wstring path(32768,L'\0');DWORD n=static_cast<DWORD>(path.size());
 if(!QueryFullProcessImageNameW(raw,0,path.data(),&n))throw Error(7,"IDENTITY_UNVERIFIED","runtimeObservation","Cannot query executable path",GetLastError());
 path.resize(n);p->path=path;
 USHORT process=0,native=0;
 if(IsWow64Process2(raw,&process,&native)){USHORT m=process==IMAGE_FILE_MACHINE_UNKNOWN?native:process;p->arch=m==IMAGE_FILE_MACHINE_I386?"x86":m==IMAGE_FILE_MACHINE_AMD64?"x64":m==IMAGE_FILE_MACHINE_ARM64?"arm64":"unknown";}else p->archError=GetLastError();
 #ifdef ANALYZER_TESTING
 if(runtimeFaults().unknownArchitecture){p->arch="unknown";p->archError=ERROR_NOT_SUPPORTED;}
#endif
 return p;
}
std::vector<Raw> snapshot([[maybe_unused]] unsigned cycle){
#ifdef ANALYZER_TESTING
 if(runtimeFaults().processCycle==static_cast<int>(cycle))throw Error(7,"SNAPSHOT_FAILED","runtimeObservation","Controlled process snapshot failure",runtimeFaults().processError);
#endif
 Handle s(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
 if(s.h==INVALID_HANDLE_VALUE)throw Error(7,"SNAPSHOT_FAILED","runtimeObservation","Cannot create process snapshot",GetLastError());
 PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);std::vector<Raw> rows;
 if(!Process32FirstW(s.h,&entry))throw Error(7,"SNAPSHOT_FAILED","runtimeObservation","Cannot enumerate process snapshot",GetLastError());
 do{if(rows.size()>=8192)throw Error(7,"BUDGET_EXCEEDED","runtimeObservation","Global process snapshot exceeds budget");rows.push_back({entry.th32ProcessID,entry.th32ParentProcessID,entry.szExeFile});}while(Process32NextW(s.h,&entry));
 if(GetLastError()!=ERROR_NO_MORE_FILES)throw Error(7,"SNAPSHOT_FAILED","runtimeObservation","Process enumeration incomplete",GetLastError());
 std::sort(rows.begin(),rows.end(),[](const Raw&a,const Raw&b){return a.pid<b.pid;});return rows;
}
std::string session(){unsigned char bytes[16]{};if(BCryptGenRandom(nullptr,bytes,sizeof(bytes),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)throw Error(5,"RANDOM_FAILURE","runtimeObservation","Cannot create observation identity");std::string s;for(auto c:bytes){s+="0123456789abcdef"[c>>4];s+="0123456789abcdef"[c&15];}return s;}
void issue(Json& report,Json& cycle,std::string code,DWORD pid,DWORD native=0){
 cycle["status"]="partial";cycle["diagnostics"].push_back({{"code",code},{"pid",pid},{"cycle",cycle["index"]},{"nativeError",native?Json(native):Json(nullptr)}});
 diagnostic(report,code,"warning","runtimeObservation","PID "+std::to_string(pid)+", cycle "+cycle["index"].dump(),native);
}
std::string addFact(Json& report,Json& value,bool module){
 auto& rt=report["runtimeObservation"];
 Json fact={{"source","runtime"},{"kind",module?"module_presence":"process_presence"},{"method","toolhelp_snapshot"},{"subject",{{"pid",value["pid"]},{"processId",module?value["processId"]:value["id"]},{"modulePath",module?value["path"]:Json(nullptr)}}},{"observation",{{"sessionId",rt["sessionId"]},{"cycle",value["cycle"]},{"observedAt",value["observedAt"]}}},{"value",value},{"meaning","snapshot_presence_only"}};
 auto id=runtimeEvidenceId(fact);fact["id"]=id;report["evidence"].push_back(fact);value["evidenceId"]=id;
 RuntimeEvent event;event.id="event:"+id;event.type=module?"module_observed":"process_observed";event.sessionId=rt["sessionId"];event.observedAt=value["observedAt"];event.cycle=value["cycle"];event.pid=value["pid"];event.processId=module?value["processId"]:value["id"];event.modulePath=module?value["path"]:Json(nullptr);event.evidenceId=id;rt["events"].push_back(event.json());return id;
}
void modules(Identity& p,unsigned index,Json& report,Json& cycle){
 auto& rt=report["runtimeObservation"];HANDLE raw=INVALID_HANDLE_VALUE;DWORD error=0;
 for(unsigned attempt=0;attempt<3;++attempt){
#ifdef ANALYZER_TESTING
  if(runtimeFaults().badLength){--runtimeFaults().badLength;error=ERROR_BAD_LENGTH;continue;}
  if(runtimeFaults().moduleCycle==static_cast<int>(index)){error=runtimeFaults().moduleError;break;}
#endif
  raw=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,p.pid);if(raw!=INVALID_HANDLE_VALUE)break;error=GetLastError();if(error!=ERROR_BAD_LENGTH)break;
 }
 if(raw==INVALID_HANDLE_VALUE){issue(report,cycle,error==ERROR_ACCESS_DENIED?"ACCESS_DENIED":"MODULE_ENUMERATION_FAILED",p.pid,error);return;}
 Handle snap(raw);MODULEENTRY32W m{};m.dwSize=sizeof(m);
 #ifdef ANALYZER_TESTING
 if(runtimeFaults().firstModuleCycle==static_cast<int>(index)){issue(report,cycle,"MODULE_ENUMERATION_FAILED",p.pid,ERROR_PARTIAL_COPY);return;}
#endif
 if(!Module32FirstW(raw,&m)){issue(report,cycle,"MODULE_ENUMERATION_FAILED",p.pid,GetLastError());return;}
 unsigned count=0,limit=1024;
#ifdef ANALYZER_TESTING
 limit=runtimeFaults().moduleLimit;
#endif
 std::vector<Json> entries;
 do{
  if(count++>=limit||rt["modules"].size()+entries.size()>=32768){issue(report,cycle,"BUDGET_EXCEEDED",p.pid);break;}
  std::ostringstream address;address<<"0x"<<std::hex<<reinterpret_cast<uintptr_t>(m.modBaseAddr);
  bool reliable=wcsnlen(m.szExePath,MAX_PATH)<MAX_PATH-1;
  entries.push_back({{"pid",p.pid},{"processId",p.id},{"name",utf8(m.szModule)},{"path",utf8(m.szExePath)},{"pathReliable",reliable},{"baseAddress",address.str()},{"size",m.modBaseSize},{"architecture","unknown"},{"architectureReason","MODULE_ARCHITECTURE_NOT_VERIFIED"},{"source","toolhelp_snapshot"},{"cycle",index},{"observedAt",now()}});
  if(!reliable)issue(report,cycle,"MODULE_PATH_TRUNCATED",p.pid);
#ifdef ANALYZER_TESTING
  if(runtimeFaults().nextModuleCycle==static_cast<int>(index)){issue(report,cycle,"MODULE_ENUMERATION_FAILED",p.pid,ERROR_PARTIAL_COPY);break;}
#endif
  if(!Module32NextW(raw,&m)){if(GetLastError()!=ERROR_NO_MORE_FILES)issue(report,cycle,"MODULE_ENUMERATION_FAILED",p.pid,GetLastError());break;}
 }while(true);
 for(auto& v:normalizeRuntimeModules(std::move(entries))){addFact(report,v,true);rt["modules"].push_back(v);}
 if(WaitForSingleObject(p.handle.h,0)==WAIT_OBJECT_0)issue(report,cycle,"PROCESS_EXITED",p.pid);
}
Json loadBaseline(const std::wstring& input){
 auto path=localPath(input);auto held=protectPath(path);
 Handle h(CreateFileW(extended(path).c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 if(h.h==INVALID_HANDLE_VALUE)throw Error(3,"BASELINE_OPEN","runtimeObservation","Cannot open baseline",GetLastError());
 LARGE_INTEGER size{};if(!GetFileSizeEx(h.h,&size)||size.QuadPart<=0||size.QuadPart>32*1024*1024)throw Error(3,"BASELINE_INVALID","runtimeObservation","Baseline exceeds bounds");
 std::string bytes(static_cast<size_t>(size.QuadPart),'\0');DWORD got=0;if(!ReadFile(h.h,bytes.data(),static_cast<DWORD>(bytes.size()),&got,nullptr)||got!=bytes.size())throw Error(3,"BASELINE_INVALID","runtimeObservation","Cannot read baseline");
 try{auto r=Json::parse(bytes,[](int depth,Json::parse_event_t,Json&){if(depth>64)throw Error(3,"BASELINE_INVALID","runtimeObservation","Baseline nesting exceeds 64");return true;});validateBaseline(r);return r;}catch(const Error&){throw;}catch(const std::exception&){throw Error(3,"BASELINE_INVALID","runtimeObservation","Malformed baseline JSON");}
}
}
void validateBaseline(const Json& r){
 auto bad=[](){throw Error(3,"BASELINE_INVALID","runtimeObservation","Expected valid static baseline report (schema 1 revision 2/7/8/9/10/11)");};
 try{
  if(!r.is_object()||r.value("schemaVersion",0)!=1||!r.contains("analysis")||!r["analysis"].is_object()||r["analysis"].value("mode","")!="static")bad();
  const int rev=r.value("schemaRevision",0);
  if(rev!=2&&rev!=7&&rev!=8&&rev!=9&&rev!=10&&rev!=11)bad();
  if(!r.contains("analyzerVersion")||!r["analyzerVersion"].is_string()||!r.contains("rulesetVersion")||!r["rulesetVersion"].is_string())bad();
  if(rev==2&&r["rulesetVersion"]!="0.1-r2")bad();
  for(auto key:{"application","capabilities","analysis","framework","processModel","timezoneSources","timezoneSourceEvidence","staticAnalysis"})if(!r.contains(key)||!r[key].is_object())bad();
  for(auto key:{"evidence","diagnostics","limitations","recommendedAdapters"})if(!r.contains(key)||!r[key].is_array())bad();
  if(!r["application"].contains("path")||!r["application"]["path"].is_string()||!r["application"].contains("sha256")||!r["application"]["sha256"].is_string())bad();
  auto hash=r["application"]["sha256"].get<std::string>();if(hash.size()!=64||hash.find_first_not_of("0123456789abcdef")!=std::string::npos)bad();
  if(rev==2){
   if(r["capabilities"]!=Json({{"staticAnalysis",true},{"runtimeAnalysis",false},{"apiTrace",false},{"registryTrace",false}}))bad();
  }else{
   if(!r.contains("request")||!r["request"].is_object()||r["request"].value("entry","")!="analyze")bad();
   if(!r.contains("capabilityResults")||!r["capabilityResults"].is_array()||r["capabilityResults"].size()!=10)bad();
   if(r["capabilities"].value("staticAnalysis",false)!=true)bad();
  }
 if(r["analysis"].value("status","")!="complete"&&r["analysis"].value("status","")!="partial")bad();
 auto expectedApplication=envelope(L"")["application"];for(auto& [key,value]:expectedApplication.items()){if(!r["application"].contains(key))bad();}
 for(auto key:{"framework","timezoneSources","timezoneSourceEvidence","staticAnalysis","processModel"})if(r[key].empty())bad();
 std::set<std::string> ids;
 for(auto&e:r["evidence"]){if(!e.is_object()||e.value("source","")!="static"||!e.contains("id")||!e["id"].is_string()||!ids.insert(e["id"].get<std::string>()).second)bad();
  for(auto key:{"method","artifact","locator","category","key","detail"})if(!e.contains(key)||!e[key].is_string())bad();
  if(!e.contains("value")||!e.contains("confidence")||!e["confidence"].is_number())bad();
  if(e["id"].get<std::string>()!="s:"+sha256(Json::array({r["application"]["sha256"],e["method"],e["artifact"],e["locator"],e["value"]}).dump()))bad();
 }
 // Every named evidence reference anywhere in the preserved static report must resolve.
 auto walk=[&](auto&& self,const Json& v)->void{if(v.is_object()){for(auto it=v.begin();it!=v.end();++it){if(it.key()=="evidenceIds"||it.key()=="timezoneSourceEvidence"){if(it.value().is_array()){for(auto& x:it.value())if(!x.is_string()||!ids.count(x.get<std::string>()))bad();}else if(it.key()=="timezoneSourceEvidence"){for(auto& a:it.value())for(auto& x:a)if(!x.is_string()||!ids.count(x.get<std::string>()))bad();}else bad();}self(self,it.value());}}else if(v.is_array())for(auto& x:v)self(self,x);};walk(walk,r);
 }catch(const Error&){throw;}catch(const std::exception&){bad();}
}
static Result observeImpl(const ObserveOptions& options,IdentityLeases* leases,Result* precomputedStatic=nullptr){
 if(leases)leases->clear();
 if(!options.cycles||options.cycles>20||options.intervalMs>1000||(options.cycles-1)*options.intervalMs>10000||(!options.pid&&options.exe.empty()&&options.baseline.empty())||(!options.exe.empty()&&!options.baseline.empty()))throw Error(2,"ARGUMENT","runtimeObservation","Invalid observation options");
 Result out{envelope(L"")};auto& r=out.report;auto started=std::chrono::steady_clock::now();bool hasStatic=false;std::wstring expected;std::shared_ptr<Identity> root;
 r["runtimeObservation"]=runtimeEmpty();r["staticBaseline"]=nullptr;r["analysis"]["mode"]="runtime_observation";
 try{
  if(!options.baseline.empty()){
   auto base=loadBaseline(options.baseline);expected=wide(base["application"]["path"]);File file(expected);if(file.hash()!=base["application"]["sha256"].get<std::string>())throw Error(7,"BASELINE_IDENTITY_MISMATCH","runtimeObservation","Current EXE does not match preserved static baseline");file.check();expected=file.path;
   r=base;
   for(auto k:{"request","behavioralObservation","capabilityResults","trace","traceFindings"})r.erase(k);
   r["analysis"].erase("exitCode");r["analysis"].erase("exitFacts");
   r["staticBaseline"]=base;hasStatic=true;
  }else if(precomputedStatic){
   if(precomputedStatic->exitCode)return std::move(*precomputedStatic);
   r=std::move(precomputedStatic->report);hasStatic=true;expected=wide(r["application"]["path"]);r["staticBaseline"]=nullptr;
  }else if(!options.exe.empty()){
   auto stat=analyze(options.exe);if(stat.exitCode)return stat;r=std::move(stat.report);hasStatic=true;expected=wide(r["application"]["path"]);r["staticBaseline"]=nullptr;
  }
  r["schemaRevision"]=3;r["analyzerVersion"]="0.3.0";r["capabilities"]["runtimeAnalysis"]=true;r["capabilities"]["apiTrace"]=true;
  r["analysis"]["mode"]=hasStatic?"static_runtime":"runtime_observation";r["analysis"]["startedAt"]=now();
  r["runtimeObservation"]=runtimeEmpty();auto& rt=r["runtimeObservation"];rt["sessionId"]=session();rt["startedAt"]=now();rt["status"]="complete";rt["selection"]={{"pid",options.pid?Json(options.pid):Json(nullptr)},{"exe",expected.empty()?Json(nullptr):Json(utf8(expected))}};
#ifdef ANALYZER_TESTING
  if(runtimeFaults().denyRoot)throw Error(7,"ACCESS_DENIED","runtimeObservation","Controlled access denied",ERROR_ACCESS_DENIED);
#endif
  if(options.pid)root=identify(options.pid);
  else{
   unsigned matches=0;for(auto& entry:snapshot(0)){try{auto candidate=identify(entry.pid);if(samePath(candidate->path,expected)){++matches;root=std::move(candidate);}}catch(const Error&){}}
   if(matches>1)throw Error(7,"AMBIGUOUS_TARGET","runtimeObservation","Multiple exact-path instances; specify --pid");if(!root)throw Error(7,"NOT_OBSERVED","runtimeObservation","No accessible exact-path running instance observed");
  }
  if(!expected.empty()&&!samePath(expected,root->path))throw Error(7,"TARGET_IDENTITY_MISMATCH","runtimeObservation","PID executable path differs from static target");
  DWORD rootPid=root->pid;std::string rootId=root->id;r["application"]["runtimeArchitecture"]=root->arch;
  if(!hasStatic){r["application"]["path"]=utf8(root->path);r["application"]["name"]=utf8(fs::path(root->path).filename().wstring());}
  std::map<DWORD,std::shared_ptr<Identity>> known;known.emplace(rootPid,std::move(root));bool any=false,hadPartial=false;
  for(unsigned index=0;index<options.cycles;++index){
   if(index&&options.intervalMs)Sleep(options.intervalMs);
   Json cycle={{"index",index},{"startedAt",now()},{"completedAt",nullptr},{"status","complete"},{"diagnostics",Json::array()}};
   bool stop=false;cycle["moduleObservations"]=Json::array();
   if(WaitForSingleObject(known.at(rootPid)->handle.h,0)==WAIT_OBJECT_0){issue(r,cycle,"PROCESS_EXITED",rootPid);stop=true;}
   else try{
    auto rows=snapshot(index);FILETIME snapshotEnd{};GetSystemTimeAsFileTime(&snapshotEnd);std::set<DWORD> selected;std::map<DWORD,Json> parent;
    if(std::any_of(rows.begin(),rows.end(),[&](const Raw&e){return e.pid==rootPid;})){selected.insert(rootPid);parent[rootPid]=nullptr;}else issue(r,cycle,"NOT_OBSERVED",rootPid);
    unsigned limit=128;
#ifdef ANALYZER_TESTING
    limit=runtimeFaults().processLimit;
#endif
    bool changed=true;std::set<DWORD> attempted;
    while(changed){changed=false;for(auto& row:rows){if(selected.count(row.pid)||!selected.count(row.ppid)||attempted.count(row.pid))continue;attempted.insert(row.pid);
     if(selected.size()>=limit){issue(r,cycle,"BUDGET_EXCEEDED",row.pid);continue;}
     try{
      if(!known.count(row.pid))known.emplace(row.pid,identify(row.pid));auto& child=*known.at(row.pid);auto& par=*known.at(row.ppid);
      if(WaitForSingleObject(child.handle.h,0)==WAIT_OBJECT_0){issue(r,cycle,"PROCESS_EXITED",row.pid);continue;}
      if(child.created>ticks(snapshotEnd)||!runtimeParent(par.created,child.created)){issue(r,cycle,"IDENTITY_UNVERIFIED",row.pid);continue;}
      selected.insert(row.pid);parent[row.pid]=par.id;changed=true;
     }catch(const Error&e){issue(r,cycle,e.code,row.pid,e.native);}
    }}
    for(auto& row:rows)if(selected.count(row.pid)){
     auto& p=*known.at(row.pid);if(p.arch=="unknown")issue(r,cycle,"UNKNOWN",p.pid,p.archError);
     Json value={{"id",p.id},{"pid",p.pid},{"parentPid",row.ppid},{"parentId",parent[p.pid]},{"name",utf8(row.name)},{"path",utf8(p.path)},{"runtimeArchitecture",p.arch},{"creationTimeTicks",std::to_string(p.created)},{"cycle",index},{"observedAt",now()}};
          addFact(r,value,false);rt["processes"].push_back(value);any=true;
     if(leases)leases->push_back({known.at(row.pid),value["evidenceId"].get<std::string>(),index});
     auto before=rt["modules"].size(),errors=cycle["diagnostics"].size();modules(p,index,r,cycle);
     std::string state="complete";
     for(size_t d=errors;d<cycle["diagnostics"].size();++d){auto code=cycle["diagnostics"][d]["code"].get<std::string>();state=code=="ACCESS_DENIED"?"access_denied":code=="PROCESS_EXITED"?"process_exited":"partial";}
     cycle["moduleObservations"].push_back({{"pid",p.pid},{"processId",p.id},{"status",state},{"recordCount",rt["modules"].size()-before}});
    }
       for(auto& [knownPid,identity]:known)if(knownPid!=rootPid&&!selected.count(knownPid))issue(r,cycle,WaitForSingleObject(identity->handle.h,0)==WAIT_OBJECT_0?"PROCESS_EXITED":"NOT_OBSERVED",knownPid);
   }catch(const Error&e){issue(r,cycle,e.code,rootPid,e.native);}
   cycle["completedAt"]=now();hadPartial=hadPartial||cycle["status"]!="complete";rt["cycles"].push_back(cycle);if(stop)break;
  }
  rt["status"]=!any?"failed":hadPartial?"partial":"complete";out.exitCode=any?0:7;
  if(hasStatic){
   bool incomplete=rt["status"]!="complete";
   for(auto& e:r["evidence"]){if(e.value("source","")!="static")continue;
    // Existing V0.1 keys are inspected without altering their values.
    std::string candidate;
    if(e.value("key","")=="import_dll"||e.value("key","")=="delay_import_dll")candidate=e["value"].value("dll",""); else if(e.value("method","")=="directory_metadata"&&e["value"].value("state","")=="present_file")candidate=utf8((fs::path(wide(r["application"]["path"])).parent_path()/wide(e.value("artifact",""))).wstring());
    if(candidate.empty()||lower(candidate).find(".dll")==std::string::npos)continue;
    auto end=lower(candidate).find(".dll");if(end+4!=candidate.size())continue;
    bool full=candidate.find('\\')!=std::string::npos||candidate.find('/')!=std::string::npos;Json hits=Json::array();
    for(auto&m:rt["modules"]){if(full?!m["pathReliable"].get<bool>():false)continue;auto target=full?m["path"].get<std::string>():m["name"].get<std::string>();if(samePath(wide(candidate),wide(target)))hits.push_back(m["evidenceId"]);}
    rt["comparisons"].push_back({{"staticEvidenceId",e["id"]},{"status",!hits.empty()?"observed_module":incomplete?"unknown":"not_observed"},{"matchKind",full?"exact_path":"name_only"},{"runtimeEvidenceIds",hits}});
   }
  }
 }catch(const Error&e){out.exitCode=e.exitCode;r["runtimeObservation"]["status"]="failed";diagnostic(r,e.code,"error","runtimeObservation",e.what(),e.native);}
 catch(const std::exception&e){out.exitCode=5;r["runtimeObservation"]["status"]="failed";diagnostic(r,"INTERNAL_ERROR","error","runtimeObservation",e.what());}
 auto& rt=r["runtimeObservation"];rt["completedAt"]=now();
 auto& limits=r["limitations"];limits.erase(std::remove(limits.begin(),limits.end(),Json("STATIC_ONLY")),limits.end());limits.push_back("RUNTIME_SNAPSHOT_NOT_API_TRACE");r["analysis"]["stageStatus"]["runtimeObservation"]=rt["status"];
 if(rt["status"]=="failed")r["analysis"]["status"]="failed";else if(rt["status"]=="partial")r["analysis"]["status"]="partial";
 r["analysis"]["durationMs"]=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-started).count();return out;
}
Result observe(const ObserveOptions& options){return observeImpl(options,nullptr);}
Result observeWithStatic(const ObserveOptions& options,Result staticResult){return observeImpl(options,nullptr,&staticResult);}
void appendRuntimeCycle(Result& out,DWORD rootPid,const std::vector<DWORD>& trackedPids){
 auto& r=out.report;auto& rt=r["runtimeObservation"];
 if(out.exitCode!=0||rt.value("status","")=="not_run"||rt.value("status","")=="failed"||rt["processes"].empty())return;
 const std::string expectedId=rt["processes"][0].value("id","");
 try{
  const unsigned index=static_cast<unsigned>(rt["cycles"].size());
  Json cycle={{"index",index},{"startedAt",now()},{"completedAt",nullptr},{"status","complete"},{"diagnostics",Json::array()},{"moduleObservations",Json::array()}};
  auto rows=snapshot(index);FILETIME snapshotEnd{};GetSystemTimeAsFileTime(&snapshotEnd);
  std::map<DWORD,std::shared_ptr<Identity>> known;
  std::set<DWORD> selected;std::map<DWORD,Json> parent;
  if(std::any_of(rows.begin(),rows.end(),[&](const Raw& e){return e.pid==rootPid;})){
   try{
    auto root=identify(rootPid);
    if(root->id==expectedId){known.emplace(rootPid,root);selected.insert(rootPid);parent[rootPid]=nullptr;}
   }catch(const Error&){}
  }
  for(DWORD tpid:trackedPids){
   if(!tpid||selected.count(tpid))continue;
   if(!std::any_of(rows.begin(),rows.end(),[&](const Raw& e){return e.pid==tpid;}))continue;
   try{
    auto proc=identify(tpid);
    if(WaitForSingleObject(proc->handle.h,0)==WAIT_OBJECT_0)continue;
    if(proc->created>ticks(snapshotEnd))continue;
    known.emplace(tpid,proc);selected.insert(tpid);parent[tpid]=nullptr;
   }catch(const Error&){}
  }
  if(selected.empty())return;
  // Link parentId among seeded tracked processes only when parent is also present in this cycle.
  for(const auto& row:rows){
   if(!selected.count(row.pid)||row.pid==rootPid||!selected.count(row.ppid))continue;
   auto& child=*known.at(row.pid);auto& par=*known.at(row.ppid);
   if(runtimeParent(par.created,child.created))parent[row.pid]=par.id;
  }
  bool changed=true;std::set<DWORD> attempted;
  while(changed){changed=false;for(auto& row:rows){
   if(selected.count(row.pid)||!selected.count(row.ppid)||attempted.count(row.pid))continue;
   attempted.insert(row.pid);if(selected.size()>=128)continue;
   try{
    auto child=identify(row.pid);auto& par=*known.at(row.ppid);
    if(WaitForSingleObject(child->handle.h,0)==WAIT_OBJECT_0)continue;
    if(child->created>ticks(snapshotEnd)||!runtimeParent(par.created,child->created))continue;
    known.emplace(row.pid,child);selected.insert(row.pid);parent[row.pid]=par.id;changed=true;
   }catch(const Error&){}
  }}
  for(auto& row:rows)if(selected.count(row.pid)){
   auto& p=*known.at(row.pid);
   Json value={{"id",p.id},{"pid",p.pid},{"parentPid",row.ppid},{"parentId",parent[p.pid]},{"name",utf8(row.name)},{"path",utf8(p.path)},{"runtimeArchitecture",p.arch},{"creationTimeTicks",std::to_string(p.created)},{"cycle",index},{"observedAt",now()}};
   addFact(r,value,false);rt["processes"].push_back(value);
   const auto before=rt["modules"].size(),errors=cycle["diagnostics"].size();
   modules(p,index,r,cycle);
   std::string state="complete";
   for(size_t d=errors;d<cycle["diagnostics"].size();++d){auto code=cycle["diagnostics"][d]["code"].get<std::string>();state=code=="ACCESS_DENIED"?"access_denied":code=="PROCESS_EXITED"?"process_exited":"partial";}
   cycle["moduleObservations"].push_back({{"pid",p.pid},{"processId",p.id},{"status",state},{"recordCount",rt["modules"].size()-before}});
  }
  cycle["completedAt"]=now();rt["cycles"].push_back(cycle);
  if(cycle["status"]!="complete"&&rt["status"]=="complete")rt["status"]="partial";
  rt["completedAt"]=now();
  r["analysis"]["stageStatus"]["runtimeObservation"]=rt["status"];
  if(rt["status"]=="partial"&&r["analysis"]["status"]=="complete")r["analysis"]["status"]="partial";
  rt["comparisons"]=Json::array();
  const bool incomplete=rt["status"]!="complete";
  for(auto& e:r["evidence"]){if(e.value("source","")!="static")continue;
   std::string candidate;
   if(e.value("key","")=="import_dll"||e.value("key","")=="delay_import_dll")candidate=e["value"].value("dll",""); else if(e.value("method","")=="directory_metadata"&&e["value"].value("state","")=="present_file")candidate=utf8((fs::path(wide(r["application"]["path"])).parent_path()/wide(e.value("artifact",""))).wstring());
   if(candidate.empty()||lower(candidate).find(".dll")==std::string::npos)continue;
   auto end=lower(candidate).find(".dll");if(end+4!=candidate.size())continue;
   bool full=candidate.find('\\')!=std::string::npos||candidate.find('/')!=std::string::npos;Json hits=Json::array();
   for(auto& m:rt["modules"]){if(full?!m["pathReliable"].get<bool>():false)continue;auto target=full?m["path"].get<std::string>():m["name"].get<std::string>();if(samePath(wide(candidate),wide(target)))hits.push_back(m["evidenceId"]);}
   rt["comparisons"].push_back({{"staticEvidenceId",e["id"]},{"status",!hits.empty()?"observed_module":incomplete?"unknown":"not_observed"},{"matchKind",full?"exact_path":"name_only"},{"runtimeEvidenceIds",hits}});
  }
 }catch(const Error&){/* Target exited or unavailable before optional supplemental cycle; keep initial snapshot intact. */}
}
Result observeWithLeases(const ObserveOptions& options,IdentityLeases& leases){return observeImpl(options,&leases);}
void verifyIdentityLease(const ProcessIdentityLease& lease){
 auto wait=WaitForSingleObject(lease.handle.h,0);
 if(wait==WAIT_OBJECT_0)throw Error(7,"PROCESS_EXITED","runtimeObservation","Retained process lease has exited");
 if(wait!=WAIT_TIMEOUT)throw Error(7,"IDENTITY_UNVERIFIED","runtimeObservation","Retained process lease is invalid",GetLastError());
 FILETIME created{},exit{},kernel{},user{};
 if(!GetProcessTimes(lease.handle.h,&created,&exit,&kernel,&user))throw Error(7,"IDENTITY_UNVERIFIED","runtimeObservation","Cannot recheck retained identity",GetLastError());
 std::wstring path(32768,L'\0');DWORD size=static_cast<DWORD>(path.size());
 if(!QueryFullProcessImageNameW(lease.handle.h,0,path.data(),&size))throw Error(7,"IDENTITY_UNVERIFIED","runtimeObservation","Cannot recheck retained path",GetLastError());
 path.resize(size);
 if(ticks(created)!=lease.created||!samePath(path,lease.path)||GetProcessId(lease.handle.h)!=lease.pid||lease.id!="p:"+std::to_string(lease.pid)+":"+std::to_string(lease.created))
  throw Error(7,"TARGET_IDENTITY_MISMATCH","runtimeObservation","Retained process identity changed");
 if(lease.arch!="x64"&&lease.arch!="x86")throw Error(7,"ARCHITECTURE_UNSUPPORTED","runtimeObservation","Trace requires verified x64 or x86 architecture");
 USHORT process=0,native=0;
 if(!IsWow64Process2(lease.handle.h,&process,&native))throw Error(7,"IDENTITY_UNVERIFIED","runtimeObservation","Cannot recheck retained architecture",GetLastError());
 const auto machine=process==IMAGE_FILE_MACHINE_UNKNOWN?native:process;
 const std::string actual=machine==IMAGE_FILE_MACHINE_I386?"x86":machine==IMAGE_FILE_MACHINE_AMD64?"x64":"unsupported";
 if(actual!=lease.arch)throw Error(7,"TARGET_IDENTITY_MISMATCH","runtimeObservation","Retained architecture differs from current process");
}
}






