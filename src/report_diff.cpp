#include "report_diff.h"
#include <algorithm>
#include <set>
#include <sstream>
namespace analyzer::v10 {
namespace {
Json setDiff(const std::set<std::string>& a,const std::set<std::string>& b){
 Json out=Json::array();
 for(const auto& x:a)if(!b.count(x))out.push_back(x);
 return out;
}
std::set<std::string> extractDlls(const Json& r,const char* kind){
 std::set<std::string> out;
 if(!r.contains("staticAnalysis")||!r["staticAnalysis"].is_object())return out;
 const auto& imp=r["staticAnalysis"].value("imports",Json::object());
 if(!imp.contains(kind)||!imp[kind].is_object()||!imp[kind].contains("modules"))return out;
 for(const auto& m:imp[kind]["modules"])if(m.is_object()&&m.contains("dll")&&m["dll"].is_string())out.insert(m["dll"].get<std::string>());
 return out;
}
std::set<std::string> extractApis(const Json& r,std::size_t& eventCount,std::set<std::string>& callers){
 std::set<std::string> out;eventCount=0;
 if(!r.contains("behavioralObservation")||!r["behavioralObservation"].is_object())return out;
 const auto& bo=r["behavioralObservation"];
 if(!bo.contains("events")||!bo["events"].is_array())return out;
 eventCount=bo["events"].size();
 for(const auto& e:bo["events"]){
  if(e.contains("api")&&e["api"].is_string())out.insert(e["api"].get<std::string>());
  if(e.contains("callerModule")&&e["callerModule"].is_object()&&e["callerModule"].value("status","")=="resolved"&&e["callerModule"].contains("name")&&e["callerModule"]["name"].is_string())
   callers.insert(lower(e["callerModule"]["name"].get<std::string>()));
 }
 return out;
}
std::set<std::string> extractRegKeys(const Json& r,std::size_t& regCount){
 std::set<std::string> out;regCount=0;
 if(!r.contains("behavioralObservation")||!r["behavioralObservation"].is_object())return out;
 const auto& bo=r["behavioralObservation"];
 if(!bo.contains("registryEvents")||!bo["registryEvents"].is_array())return out;
 regCount=bo["registryEvents"].size();
 for(const auto& e:bo["registryEvents"])if(e.contains("keyPath")&&e["keyPath"].is_string())out.insert(e["keyPath"].get<std::string>());
 return out;
}
std::set<std::string> extractAdapters(const Json& r){
 std::set<std::string> out;
 if(!r.contains("recommendedAdapters")||!r["recommendedAdapters"].is_array())return out;
 for(const auto& a:r["recommendedAdapters"])if(a.is_object()&&a.contains("adapterId")&&a["adapterId"].is_string())out.insert(a["adapterId"].get<std::string>());
 return out;
}
}
Json diffReports(const Json& before,const Json& after){
 const auto normA=extractDlls(before,"normal"),normB=extractDlls(after,"normal");
 const auto delayA=extractDlls(before,"delay"),delayB=extractDlls(after,"delay");
 std::size_t evCntA=0,evCntB=0,regCntA=0,regCntB=0;
 std::set<std::string> calA,calB;
 const auto apiA=extractApis(before,evCntA,calA),apiB=extractApis(after,evCntB,calB);
 const auto regA=extractRegKeys(before,regCntA),regB=extractRegKeys(after,regCntB);
 const auto adpA=extractAdapters(before),adpB=extractAdapters(after);
 const std::string fwA=before.value("framework",Json::object()).value("type","unknown");
 const std::string fwB=after.value("framework",Json::object()).value("type","unknown");
 const std::string pmA=before.value("processModel",Json::object()).value("type","unknown");
 const std::string pmB=after.value("processModel",Json::object()).value("type","unknown");
 const auto addedNorm=setDiff(normB,normA),removedNorm=setDiff(normA,normB);
 const auto addedDelay=setDiff(delayB,delayA),removedDelay=setDiff(delayA,delayB);
 const auto addedApis=setDiff(apiB,apiA),removedApis=setDiff(apiA,apiB);
 const auto addedCallers=setDiff(calB,calA),removedCallers=setDiff(calA,calB);
 const auto addedReg=setDiff(regB,regA),removedReg=setDiff(regA,regB);
 const auto addedAdp=setDiff(adpB,adpA),removedAdp=setDiff(adpA,adpB);
 const bool hasStatic=!addedNorm.empty()||!removedNorm.empty()||!addedDelay.empty()||!removedDelay.empty()||fwA!=fwB;
 const bool hasBeh=!addedApis.empty()||!removedApis.empty()||!addedCallers.empty()||!removedCallers.empty()||!addedReg.empty()||!removedReg.empty()||pmA!=pmB;
 const bool hasRec=!addedAdp.empty()||!removedAdp.empty()||pmA!=pmB;
 return {
  {"diffSchemaVersion",1},
  {"before",{{"analyzerVersion",before.value("analyzerVersion","")},{"schemaRevision",before.value("schemaRevision",0)},{"sha256",before.value("application",Json::object()).value("sha256",Json(nullptr))},{"status",before.value("analysis",Json::object()).value("status","")}}},
  {"after",{{"analyzerVersion",after.value("analyzerVersion","")},{"schemaRevision",after.value("schemaRevision",0)},{"sha256",after.value("application",Json::object()).value("sha256",Json(nullptr))},{"status",after.value("analysis",Json::object()).value("status","")}}},
  {"summary",{{"hasStaticChanges",hasStatic},{"hasBehavioralChanges",hasBeh},{"hasRecommendationChanges",hasRec}}},
  {"staticChanges",{{"frameworkBefore",fwA},{"frameworkAfter",fwB},{"addedNormalDlls",addedNorm},{"removedNormalDlls",removedNorm},{"addedDelayDlls",addedDelay},{"removedDelayDlls",removedDelay}}},
  {"behavioralChanges",{{"eventCountBefore",evCntA},{"eventCountAfter",evCntB},{"addedApis",addedApis},{"removedApis",removedApis},{"addedCallerModules",addedCallers},{"removedCallerModules",removedCallers},{"registryEventCountBefore",regCntA},{"registryEventCountAfter",regCntB},{"addedRegistryKeys",addedReg},{"removedRegistryKeys",removedReg}}},
  {"recommendationChanges",{{"processModelBefore",pmA},{"processModelAfter",pmB},{"addedAdapters",addedAdp},{"removedAdapters",removedAdp}}}
 };
}
std::string renderDiffMarkdown(const Json& d){
 std::ostringstream o;
 o<<"# Analyzer Report Diff\n\n";
 o<<"- **Before**: v"<<d["before"]["analyzerVersion"].get<std::string>()<<" (rev "<<d["before"]["schemaRevision"]<<", status="<<d["before"]["status"].get<std::string>()<<")\n";
 o<<"- **After**: v"<<d["after"]["analyzerVersion"].get<std::string>()<<" (rev "<<d["after"]["schemaRevision"]<<", status="<<d["after"]["status"].get<std::string>()<<")\n";
 o<<"- **Static Changes**: "<<(d["summary"]["hasStaticChanges"].get<bool>()?"YES":"NO")<<" | **Behavioral Changes**: "<<(d["summary"]["hasBehavioralChanges"].get<bool>()?"YES":"NO");
 if(d["summary"].contains("hasRecommendationChanges"))o<<" | **Recommendation Changes**: "<<(d["summary"]["hasRecommendationChanges"].get<bool>()?"YES":"NO");
 o<<"\n\n";
 const auto& bc=d["behavioralChanges"];
 o<<"## Behavioral Delta\n\n";
 o<<"- API Events: "<<bc["eventCountBefore"]<<" -> "<<bc["eventCountAfter"]<<"\n";
 o<<"- Added APIs: "<<bc["addedApis"].dump()<<"\n- Removed APIs: "<<bc["removedApis"].dump()<<"\n";
 o<<"- Added Caller Modules: "<<bc["addedCallerModules"].dump()<<"\n- Removed Caller Modules: "<<bc["removedCallerModules"].dump()<<"\n";
 o<<"- Registry Events: "<<bc["registryEventCountBefore"]<<" -> "<<bc["registryEventCountAfter"]<<"\n";
 o<<"- Added Registry Keys: "<<bc["addedRegistryKeys"].dump()<<"\n- Removed Registry Keys: "<<bc["removedRegistryKeys"].dump()<<"\n\n";
 const auto& rc=d["recommendationChanges"];
 o<<"## Recommendations Delta\n\n";
 o<<"- Process Model: `"<<rc["processModelBefore"].get<std::string>()<<"` -> `"<<rc["processModelAfter"].get<std::string>()<<"`\n";
 o<<"- Added Adapters: "<<rc["addedAdapters"].dump()<<"\n- Removed Adapters: "<<rc["removedAdapters"].dump()<<"\n";
 return o.str();
}
}
