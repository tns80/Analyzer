#include "recommendations.h"
#include <algorithm>
#include <set>
#include <map>
namespace analyzer::v10 {
namespace {
Json sortedArray(const std::set<std::string>& items){
 Json out=Json::array();
 for(const auto& s:items)out.push_back(s);
 return out;
}
bool isCrtModule(const std::string& name){
 const auto n=lower(name);
 return n=="ucrtbase.dll"||n=="msvcrt.dll"||n.rfind("msvcr",0)==0||n.rfind("vcruntime",0)==0||n.rfind("api-ms-win-crt-time",0)==0;
}
bool isV11CrtApi(const std::string& api){
 return api=="_tzset"||api=="_localtime64_s"||api=="_localtime64"||api=="_localtime32_s"||api=="_mktime64"||api=="_get_timezone"||api=="_get_daylight"||api=="_get_dstbias";
}
}
Json synthesizeProcessModel(const Json& r){
 std::set<std::string> procIds,archs,evIds;
 if(r.contains("runtimeObservation")&&r["runtimeObservation"].is_object()&&r["runtimeObservation"].contains("processes")){
  for(const auto& p:r["runtimeObservation"]["processes"]){
   if(p.contains("id")&&p["id"].is_string())procIds.insert(p["id"].get<std::string>());
   if(p.contains("runtimeArchitecture")&&p["runtimeArchitecture"].is_string()){
    const auto a=p["runtimeArchitecture"].get<std::string>();
    if(a=="x64"||a=="x86"||a=="arm64")archs.insert(a);
   }
   if(p.contains("evidenceId")&&p["evidenceId"].is_string())evIds.insert(p["evidenceId"].get<std::string>());
  }
 }
 if(r.contains("behavioralObservation")&&r["behavioralObservation"].is_object()&&r["behavioralObservation"].contains("processes")){
  for(const auto& p:r["behavioralObservation"]["processes"]){
   if(p.contains("processId")&&p["processId"].is_string())procIds.insert(p["processId"].get<std::string>());
   if(p.contains("architecture")&&p["architecture"].is_string()){
    const auto a=p["architecture"].get<std::string>();
    if(a=="x64"||a=="x86"||a=="arm64")archs.insert(a);
   }
   if(p.contains("processEvidenceId")&&p["processEvidenceId"].is_string())evIds.insert(p["processEvidenceId"].get<std::string>());
  }
 }
 const std::size_t count=procIds.size();
 const bool multi=count>1;
 const char* type=count==0?"unknown":multi?"multi_process_observed":"single_process_observed";
 return {
  {"type",type},
  {"observedProcessCount",count},
  {"hasChildProcesses",multi},
  {"architectures",sortedArray(archs)},
  {"evidenceIds",sortedArray(evIds)}
 };
}

Json synthesizeRecommendations(const Json& r,const Json& pm,bool enableV11Rules){
 return synthesizeRecommendations(r,pm,enableV11Rules?RulesetTier::V11_R1:RulesetTier::V10_R1);
}

Json synthesizeRecommendations(const Json& r,const Json& pm,RulesetTier tier){
 const bool enableV11Rules=(tier!=RulesetTier::V10_R1);
 const bool strictCrtIsolation=(tier==RulesetTier::V11_R2);
 std::set<std::string> validEvidence;
 if(r.contains("evidence")&&r["evidence"].is_array()){
  for(const auto& e:r["evidence"])if(e.is_object()&&e.contains("id")&&e["id"].is_string())validEvidence.insert(e["id"].get<std::string>());
 }
 auto filterIds=[&](const std::set<std::string>& raw){
  std::set<std::string> ok;
  for(const auto& id:raw)if(validEvidence.count(id))ok.insert(id);
  return ok;
 };

 // Target architectures from processModel or static PE
 std::set<std::string> targetArchs;
 if(pm.contains("architectures")&&pm["architectures"].is_array()){
  for(const auto& a:pm["architectures"])if(a.is_string())targetArchs.insert(a.get<std::string>());
 }
 if(targetArchs.empty()&&r.contains("application")&&r["application"].contains("architecture")&&r["application"]["architecture"].is_string()){
  const auto a=r["application"]["architecture"].get<std::string>();
  if(a=="x64"||a=="x86"||a=="arm64")targetArchs.insert(a);
 }

 // Collect runtime modules (lowercase name -> evidenceIds)
 std::map<std::string,std::set<std::string>> rtMods;
 if(r.contains("runtimeObservation")&&r["runtimeObservation"].is_object()&&r["runtimeObservation"].contains("modules")){
  for(const auto& m:r["runtimeObservation"]["modules"]){
   if(m.contains("name")&&m["name"].is_string()&&m.contains("evidenceId")&&m["evidenceId"].is_string()){
    rtMods[lower(m["name"].get<std::string>())].insert(m["evidenceId"].get<std::string>());
   }
  }
 }
 if(enableV11Rules&&r.contains("behavioralObservation")&&r["behavioralObservation"].is_object()&&r["behavioralObservation"].contains("moduleLoads")&&r["behavioralObservation"]["moduleLoads"].is_array()){
  for(const auto& m:r["behavioralObservation"]["moduleLoads"]){
   if(m.contains("name")&&m["name"].is_string()&&m.contains("evidenceId")&&m["evidenceId"].is_string()){
    rtMods[lower(m["name"].get<std::string>())].insert(m["evidenceId"].get<std::string>());
   }
  }
 }

 // Collect behavioral events
 std::set<std::string> apiSysDefEv,apiCallers,crtEv,crtCallers,regEv,regCallers;
 if(r.contains("behavioralObservation")&&r["behavioralObservation"].is_object()){
  const auto& bo=r["behavioralObservation"];
  if(bo.contains("events")&&bo["events"].is_array()){
   for(const auto& e:bo["events"]){
    const auto eid=e.value("evidenceId","");
    const auto api=e.value("api","");
    const auto ctx=e.value("timezoneContext","");
    const auto cm=e.value("callerModule",Json::object());
    const bool cmRes=cm.is_object()&&cm.value("status","")=="resolved"&&cm.contains("name")&&cm["name"].is_string();
    const std::string cmName=cmRes?cm["name"].get<std::string>():"";
    const bool isCrtApiHit=enableV11Rules?isV11CrtApi(api):(api=="_tzset"||api=="_localtime64_s");
    if(ctx=="system_default_requested"&&!eid.empty()&&(!strictCrtIsolation||!isCrtApiHit)){
     apiSysDefEv.insert(eid);
     if(cmRes)apiCallers.insert(cmName);
    }
    if(isCrtApiHit||(cmRes&&isCrtModule(cmName))){
     if(!eid.empty())crtEv.insert(eid);
     if(cmRes)crtCallers.insert(cmName);
    }
   }
  }
  if(bo.contains("registryEvents")&&bo["registryEvents"].is_array()){
   for(const auto& e:bo["registryEvents"]){
    const auto eid=e.value("evidenceId","");
    if(!eid.empty())regEv.insert(eid);
    const auto cm=e.value("callerModule",Json::object());
    if(cm.is_object()&&cm.value("status","")=="resolved"&&cm.contains("name")&&cm["name"].is_string())regCallers.insert(cm["name"].get<std::string>());
   }
  }
 }

 // Collect static hints
 auto tzSourceIds=[&](const char* key){
  std::set<std::string> out;
  if(r.contains("timezoneSourceEvidence")&&r["timezoneSourceEvidence"].is_object()&&r["timezoneSourceEvidence"].contains(key)){
   for(const auto& x:r["timezoneSourceEvidence"][key])if(x.is_string())out.insert(x.get<std::string>());
  }
  return out;
 };
 std::set<std::string> staticRegEv,staticAnyEv;
 if(r.contains("evidence")&&r["evidence"].is_array()){
  for(const auto& e:r["evidence"]){
   if(e.value("source","")=="static"){
    const auto id=e.value("id","");
    if(!id.empty())staticAnyEv.insert(id);
    if(e.value("key","")=="generic_registry"&&!id.empty())staticRegEv.insert(id);
   }
  }
 }

 std::vector<Json> recs;
 auto addRec=[&](const std::string& id,const std::string& cat,int prio,const std::string& app,const std::string& rationale,const std::set<std::string>& callers,const std::set<std::string>& ev,std::vector<std::string> caveats){
  auto filtered=filterIds(ev);
  if(filtered.empty())return; // Never emit an adapter recommendation without verified evidence!
  Json cav=Json::array();for(auto& c:caveats)cav.push_back(std::move(c));
  recs.push_back({
   {"adapterId",id},
   {"category",cat},
   {"priority",prio},
   {"applicability",app},
   {"targetArchitectures",sortedArray(targetArchs)},
   {"observedCallers",sortedArray(callers)},
   {"rationale",rationale},
   {"supportingEvidenceIds",sortedArray(filtered)},
   {"caveats",cav}
  });
 };

 // 1. Win32 Timezone API Hook
 if(!apiSysDefEv.empty()){
  addRec("win32_tz_api_hook","api_interception",1,"confirmed_by_behavior",
   "Behavioral observation confirmed live Win32 timezone API calls requesting system-default timezone.",
   apiCallers,apiSysDefEv,
   {"Confirmed only within the bounded observation window; unexercised code paths remain possible."});
 }else if(r.contains("timezoneSources")&&r["timezoneSources"].value("win32Api","")=="possible"){
  addRec("win32_tz_api_hook","api_interception",3,"suggested_by_static_only",
   "Static normal or delay-load PE imports include Win32 timezone APIs.",
   {},tzSourceIds("win32Api"),
   {"Static import does not prove runtime execution; verify with analyzer run."});
 }

 // 2. Win32 Timezone Registry Redirect
 if(!regEv.empty()){
  addRec("win32_tz_registry_redirect","registry_virtualization",1,"confirmed_by_behavior",
   "Behavioral registry observation confirmed direct reads against whitelisted Windows timezone registry keys.",
   regCallers,regEv,
   {"Only whitelisted HKLM timezone subtrees were monitored."});
 }else if(!staticRegEv.empty()&&r.contains("timezoneSources")&&r["timezoneSources"].value("win32Api","")=="possible"){
  addRec("win32_tz_registry_redirect","registry_virtualization",4,"suggested_by_static_only",
   "Static imports combine generic Windows registry APIs with timezone APIs; run with --trace-registry to confirm.",
   {},staticRegEv,
   {"Generic registry imports are not proof of timezone registry access."});
 }

 // 3. CRT TZ Environment / CRT Hook
 if(!crtEv.empty()){
  std::vector<std::string> crtCaveats={"Setting TZ environment variable may affect CRT localtime without altering direct Win32 API callers."};
  const bool tzEnvPresent=enableV11Rules&&r.contains("behavioralObservation")&&r["behavioralObservation"].is_object()&&r["behavioralObservation"].value("tzEnvPresent",false);
  if(tzEnvPresent){
   crtCaveats.push_back("Process environment contains a TZ variable (value intentionally not captured); CRT time functions honor TZ directly.");
  }
  addRec("crt_tz_env_override","environment_or_crt",2,"confirmed_by_behavior",
   enableV11Rules?"Behavioral observation linked timezone lookups to CRT modules or CRT timezone functions (_tzset/_localtime*/_mktime64/_get_timezone)."
                 :"Behavioral observation linked timezone lookups to CRT modules or CRT timezone functions (_tzset/_localtime64_s).",
   crtCallers,crtEv,std::move(crtCaveats));
 }

 // 4. ICU / Chromium / Electron
 auto hasRtPrefix=[&](std::initializer_list<const char*> prefixes,std::set<std::string>& hitEv){
  bool hit=false;
  for(const auto& [name,eids]:rtMods){
   for(const char* p:prefixes){if(name.rfind(p,0)==0){hit=true;hitEv.insert(eids.begin(),eids.end());}}
  }
  return hit;
 };
 if(enableV11Rules){
  const bool staticIcu=r.contains("timezoneSources")&&r["timezoneSources"].value("icu","")=="possible";
  auto ev=staticIcu?tzSourceIds("icu"):std::set<std::string>{};
  bool rtSysIcu=false;
  if(auto it=rtMods.find("icu.dll");it!=rtMods.end()){
   rtSysIcu=true;
   ev.insert(it->second.begin(),it->second.end());
  }
  const bool rtBundledIcu=hasRtPrefix({"icudt","icuuc","icuin","libcef","chrome_elf"},ev);
  const bool rtHit=rtSysIcu||rtBundledIcu;
  if(staticIcu||rtHit){
   std::vector<std::string> icuCaveats;
   if(rtSysIcu&&!rtBundledIcu){
    icuCaveats.push_back("Windows system built-in icu.dll detected (distinct from app-bundled icudtl.dat); ICU internal timezone resolution was not directly hooked.");
   }else if(rtSysIcu&&rtBundledIcu){
    icuCaveats.push_back("Both Windows system icu.dll and app-bundled ICU/Chromium modules were detected; ICU internal timezone resolution was not directly hooked.");
   }else{
    icuCaveats.push_back("App-bundled ICU/Chromium indicators (e.g. icudtl.dat/icuuc*) detected; ICU internal timezone resolution was not directly hooked.");
   }
   addRec("icu_tz_override","runtime_framework",rtHit?2:3,rtHit?"suggested_by_static_and_runtime":"suggested_by_static_only",
    rtSysIcu&&!rtBundledIcu?"Runtime observation detected Windows built-in icu.dll (Win10 1903+ / C++20 chrono); ICU may resolve IANA timezones independently of Win32 GetLocalTime."
                           :"Application exhibits ICU/Chromium indicators; ICU may cache or resolve IANA timezones independently of Win32 GetLocalTime.",
    {},ev,std::move(icuCaveats));
  }
 }else if(r.contains("timezoneSources")&&r["timezoneSources"].value("icu","")=="possible"){
  auto ev=tzSourceIds("icu");
  const bool rtHit=hasRtPrefix({"icudt","icuuc","icuin","libcef","chrome_elf"},ev);
  addRec("icu_tz_override","runtime_framework",rtHit?2:3,rtHit?"suggested_by_static_and_runtime":"suggested_by_static_only",
   "Application exhibits ICU/Chromium indicators; ICU may cache or resolve IANA timezones independently of Win32 GetLocalTime.",
   {},ev,
   {"ICU internal timezone resolution was not directly hooked."});
 }

 // 5. Node / Electron TZ Env
 if(r.contains("timezoneSources")&&r["timezoneSources"].value("node","")=="possible"){
  auto ev=tzSourceIds("node");
  const bool rtHit=hasRtPrefix({"node","chrome_elf"},ev);
  addRec("node_tz_env","runtime_framework",rtHit?2:3,rtHit?"suggested_by_static_and_runtime":"suggested_by_static_only",
   "Electron/Node.js packaging indicators present; Node/V8 honors the TZ environment variable for Intl/Date.",
   {},ev,
   {"Verify whether renderer/worker subprocesses inherit TZ consistently."});
 }

 // 6. Java -Duser.timezone
 if(r.contains("timezoneSources")&&r["timezoneSources"].value("java","")=="possible"){
  auto ev=tzSourceIds("java");
  const bool rtHit=hasRtPrefix({"jvm.dll","java.dll"},ev);
  addRec("java_user_timezone_prop","runtime_framework",rtHit?2:3,rtHit?"suggested_by_static_and_runtime":"suggested_by_static_only",
   "JVM indicators detected; Java applications typically resolve timezone via -Duser.timezone or TZ before falling back to Win32.",
   {},ev,
   {"JVM internal timezone initialization was not directly hooked."});
 }

 // 7. .NET & Qt Framework Adapters
 if(r.contains("framework")&&r["framework"].contains("candidates")&&r["framework"]["candidates"].is_array()){
  for(const auto& c:r["framework"]["candidates"]){
   const auto type=c.value("type","");
   const double conf=c.value("confidence",0.0);
   if(conf<0.60)continue;
   std::set<std::string> ev;
   if(c.contains("evidenceIds")&&c["evidenceIds"].is_array())for(const auto& x:c["evidenceIds"])if(x.is_string())ev.insert(x.get<std::string>());
   if(type=="dotnet"){
    const bool rtHit=hasRtPrefix({"coreclr.dll","clr.dll","hostfxr.dll"},ev);
    addRec("dotnet_tz_adapter","runtime_framework",rtHit?2:3,rtHit?"suggested_by_static_and_runtime":"suggested_by_static_only",
     ".NET runtime indicators present; TimeZoneInfo.Local reads Win32 dynamic timezone info and caches per process.",
     {},ev,
     {"Startup-phase capture (--capture-from-startup) is recommended because .NET caches local timezone early."});
   }else if(type=="qt"){
    const bool rtHit=hasRtPrefix({"qt5core.dll","qt6core.dll"},ev);
    addRec("qt_tz_adapter","runtime_framework",rtHit?2:3,rtHit?"suggested_by_static_and_runtime":"suggested_by_static_only",
     "Qt framework indicators present; QTimeZone/QDateTime rely on Win32 timezone APIs and registry queries.",
     {},ev,
     {"Qt may query both Win32 APIs and Windows timezone registry keys."});
   }
  }
 }

 // 8. WoW64 x86 Architecture Constraint
 if(targetArchs.count("x86")){
  std::set<std::string> ev;
  if(pm.contains("evidenceIds")&&pm["evidenceIds"].is_array())for(const auto& x:pm["evidenceIds"])if(x.is_string())ev.insert(x.get<std::string>());
  const bool beh=!ev.empty();
  if(ev.empty()&&!staticAnyEv.empty())ev.insert(*staticAnyEv.begin());
  addRec("wow64_x86_adapter_required","architecture_constraint",beh?1:2,beh?"confirmed_by_behavior":"suggested_by_static_only",
   "Target executes as 32-bit x86 (WoW64); downstream timezone adapter must deploy an x86 (32-bit) DLL/shim.",
   {},ev,
   {"64-bit DLLs cannot be injected into 32-bit WoW64 processes."});
 }

 // 9. Multi-process Propagation Constraint
 if(pm.value("type","")=="multi_process_observed"){
  std::set<std::string> ev;
  if(pm.contains("evidenceIds")&&pm["evidenceIds"].is_array())for(const auto& x:pm["evidenceIds"])if(x.is_string())ev.insert(x.get<std::string>());
  addRec("multi_process_propagation_required","process_topology",1,"confirmed_by_behavior",
   "Multiple processes were observed in the session; downstream timezone adapter must propagate across child processes.",
   {},ev,
   {"Ensure cross-bitness child processes are also handled if mixed x64/x86 trees occur."});
 }

 std::sort(recs.begin(),recs.end(),[](const Json& a,const Json& b){
  const int pa=a.at("priority").get<int>(),pb=b.at("priority").get<int>();
  if(pa!=pb)return pa<pb;
  return a.at("adapterId").get<std::string>()<b.at("adapterId").get<std::string>();
 });
 Json out=Json::array();
 for(auto& item:recs)out.push_back(std::move(item));
 return out;
}
}
