#include "report_export.h"
#include <map>
#include <sstream>
namespace analyzer::v10 {
std::string escapeHtml(const std::string& input){
 std::string out;out.reserve(input.size()+16);
 for(char c:input){
  switch(c){
   case '&':out+="&amp;";break;
   case '<':out+="&lt;";break;
   case '>':out+="&gt;";break;
   case '"':out+="&quot;";break;
   case '\'':out+="&#39;";break;
   default:out.push_back(c);break;
  }
 }
 return out;
}
static std::string strOr(const Json& obj,const char* key,const char* fallback="(none)"){
 if(!obj.is_object()||!obj.contains(key)||obj[key].is_null())return fallback;
 if(obj[key].is_string())return obj[key].get<std::string>();
 return obj[key].dump();
}
std::string renderMarkdown(const Json& r){
 std::ostringstream o;
 const auto& app=r.value("application",Json::object());
 const auto& an=r.value("analysis",Json::object());
 const auto& fw=r.value("framework",Json::object());
 const auto& pm=r.value("processModel",Json::object());
 o<<"# Analyzer Report — "<<strOr(app,"name","<target>")<<"\n\n";
 o<<"- **Analyzer Version**: `"<<strOr(r,"analyzerVersion")<<"` (Schema v"<<r.value("schemaVersion",1)<<" rev "<<r.value("schemaRevision",0)<<")\n";
 o<<"- **Mode / Status**: `"<<strOr(an,"mode")<<"` / **"<<strOr(an,"status")<<"** (Exit Code: `"<<an.value("exitCode",0)<<"`)\n";
 o<<"- **Path**: `"<<strOr(app,"path")<<"`\n";
 o<<"- **SHA-256**: `"<<strOr(app,"sha256")<<"`\n";
 o<<"- **Architecture**: Static=`"<<strOr(app,"architecture")<<"`, Runtime=`"<<strOr(app,"runtimeArchitecture")<<"`\n";
 o<<"- **Framework**: `"<<strOr(fw,"type")<<"` (heuristic score `"<<fw.value("confidence",0.0)<<"`, level `"<<strOr(fw,"confidenceLevel")<<"`)\n";
 o<<"- **Process Model**: `"<<strOr(pm,"type")<<"` (observed processes: "<<pm.value("observedProcessCount",0)<<")\n\n";

 if(r.contains("recommendedAdapters")&&r["recommendedAdapters"].is_array()&&!r["recommendedAdapters"].empty()){
  o<<"## Recommended Adapters\n\n";
  o<<"| Priority | Adapter ID | Applicability | Category | Observed Callers | Rationale |\n";
  o<<"|---:|---|---|---|---|---|\n";
  for(const auto& rec:r["recommendedAdapters"]){
   std::string callers;
   if(rec.contains("observedCallers")&&rec["observedCallers"].is_array()){
    for(std::size_t i=0;i<rec["observedCallers"].size();++i){if(i)callers+=", ";callers+=rec["observedCallers"][i].get<std::string>();}
   }
   if(callers.empty())callers="-";
   o<<"| "<<rec.value("priority",0)<<" | `"<<strOr(rec,"adapterId")<<"` | `"<<strOr(rec,"applicability")<<"` | `"<<strOr(rec,"category")<<"` | "<<callers<<" | "<<strOr(rec,"rationale")<<" |\n";
  }
  o<<"\n";
 }

 if(r.contains("behavioralObservation")&&r["behavioralObservation"].is_object()){
  const auto& bo=r["behavioralObservation"];
  o<<"## Behavioral Observation\n\n";
  o<<"- **Status**: `"<<strOr(bo,"status")<<"`\n";
  if(bo.contains("window")&&bo["window"].is_object()){
   const auto& w=bo["window"];
   o<<"- **Window**: integrity=`"<<strOr(w,"integrity")<<"`, startupCovered=`"<<(w.value("startupCovered",false)?"true":"false")<<"`, closeReason=`"<<strOr(w,"closeReason")<<"`\n";
  }
  if(bo.contains("tzEnvPresent")&&bo["tzEnvPresent"].is_boolean()){
   o<<"- **TZ Environment Variable Present**: `"<<(bo["tzEnvPresent"].get<bool>()?"true":"false")<<"`\n";
  }
  if(bo.contains("childPropagation")&&bo["childPropagation"].is_object()&&bo["childPropagation"].value("requested",false)){
   const auto& cp=bo["childPropagation"];
   o<<"- **Child Propagation**: attempted=`"<<cp.value("attempted",0)<<"`, succeeded=`"<<cp.value("succeeded",0)<<"`, skipped=`"<<cp.value("skipped",0)<<"`";
   if(cp.contains("skipReasons")&&cp["skipReasons"].is_object()){
    const auto& sr=cp["skipReasons"];
    o<<" (cig=`"<<sr.value("cig",0)<<"`, crossArch=`"<<sr.value("crossArch",0)<<"`, tableFull=`"<<sr.value("tableFull",0)<<"`, other=`"<<sr.value("other",0)<<"`)";
   }
   o<<"\n";
  }
  if(bo.contains("events")&&bo["events"].is_array()&&!bo["events"].empty()){
   std::map<std::pair<std::string,std::string>,std::size_t> counts;
   for(const auto& e:bo["events"]){
    const auto cm=e.value("callerModule",Json::object());
    const std::string caller=cm.value("status","")=="resolved"?cm.value("name","<unknown>"):"<unresolved>";
    counts[{e.value("api",""),caller}]++;
   }
   o<<"\n### Observed API Calls ("<<bo["events"].size()<<" total)\n\n| API | Caller Module | Count |\n|---|---|---:|\n";
   for(const auto& [k,cnt]:counts)o<<"| `"<<k.first<<"` | `"<<k.second<<"` | "<<cnt<<" |\n";
  }
  if(bo.contains("registryEvents")&&bo["registryEvents"].is_array()&&!bo["registryEvents"].empty()){
   o<<"\n### Whitelisted Timezone Registry Accesses ("<<bo["registryEvents"].size()<<" total)\n\n| Reg API | Key Path | Value Name | Caller Module |\n|---|---|---|---|\n";
   for(const auto& e:bo["registryEvents"]){
    const auto cm=e.value("callerModule",Json::object());
    const std::string caller=cm.value("status","")=="resolved"?cm.value("name","<unknown>"):"<unresolved>";
    o<<"| `"<<strOr(e,"regApi")<<"` | `"<<strOr(e,"keyPath")<<"` | `"<<strOr(e,"valueName","-")<<"` | `"<<caller<<"` |\n";
   }
  }
  if(bo.contains("moduleLoads")&&bo["moduleLoads"].is_array()&&!bo["moduleLoads"].empty()){
   o<<"\n### Observed Dynamic Module Loads ("<<bo["moduleLoads"].size()<<" total)\n\n| Module | Path | Base Address | Size |\n|---|---|---|---:|\n";
   for(const auto& m:bo["moduleLoads"]){
    o<<"| `"<<strOr(m,"name")<<"` | `"<<strOr(m,"path")<<"` | `"<<strOr(m,"baseAddress")<<"` | "<<m.value("size",static_cast<std::uint64_t>(0))<<" |\n";
   }
  }
  o<<"\n";
 }

 if(r.contains("capabilityResults")&&r["capabilityResults"].is_array()){
  o<<"## Capability Matrix\n\n| Capability | Status | Availability | Origin | Evidence |\n|---|---|---|---|---:|\n";
  for(const auto& c:r["capabilityResults"]){
   o<<"| `"<<strOr(c,"id")<<"` | `"<<strOr(c,"status")<<"` | `"<<strOr(c,"availability")<<"` | `"<<strOr(c,"origin")<<"` | "<<c.value("evidenceProduced",0)<<" |\n";
  }
  o<<"\n";
 }
 return o.str();
}

std::string renderHtml(const Json& r){
 std::ostringstream o;
 const auto& app=r.value("application",Json::object());
 const auto& an=r.value("analysis",Json::object());
 const auto& fw=r.value("framework",Json::object());
 const auto& pm=r.value("processModel",Json::object());
 o<<"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Analyzer Report - "<<escapeHtml(strOr(app,"name","target"))<<"</title>"
  <<"<style>body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1f2937;background:#f9fafb;line-height:1.5}"
  <<"h1,h2,h3{color:#111827}code{background:#e5e7eb;padding:0.1rem 0.35rem;border-radius:4px;font-size:0.9em}"
  <<".card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:1rem 1.25rem;margin-bottom:1.25rem}"
  <<"table{width:100%;border-collapse:collapse;font-size:0.92em}th,td{border:1px solid #e5e7eb;padding:0.45rem 0.6rem;text-align:left}th{background:#f3f4f6}"
  <<".badge{display:inline-block;padding:0.15rem 0.5rem;border-radius:999px;font-size:0.8em;font-weight:600;background:#dbeafe;color:#1e40af}"
  <<"</style></head><body>";
 o<<"<h1>Analyzer Report: "<<escapeHtml(strOr(app,"name","<target>"))<<"</h1>";
 o<<"<div class=\"card\"><h2>Overview</h2><ul>"
  <<"<li><strong>Analyzer</strong>: <code>"<<escapeHtml(strOr(r,"analyzerVersion"))<<"</code> (Schema v"<<r.value("schemaVersion",1)<<" rev "<<r.value("schemaRevision",0)<<")</li>"
  <<"<li><strong>Mode / Status</strong>: <span class=\"badge\">"<<escapeHtml(strOr(an,"status"))<<"</span> (<code>"<<escapeHtml(strOr(an,"mode"))<<"</code>, exit=<code>"<<an.value("exitCode",0)<<"</code>)</li>"
  <<"<li><strong>Path</strong>: <code>"<<escapeHtml(strOr(app,"path"))<<"</code></li>"
  <<"<li><strong>SHA-256</strong>: <code>"<<escapeHtml(strOr(app,"sha256"))<<"</code></li>"
  <<"<li><strong>Architecture</strong>: Static=<code>"<<escapeHtml(strOr(app,"architecture"))<<"</code>, Runtime=<code>"<<escapeHtml(strOr(app,"runtimeArchitecture"))<<"</code></li>"
  <<"<li><strong>Framework</strong>: <code>"<<escapeHtml(strOr(fw,"type"))<<"</code> (heuristic=<code>"<<fw.value("confidence",0.0)<<"</code>)</li>"
  <<"<li><strong>Process Model</strong>: <code>"<<escapeHtml(strOr(pm,"type"))<<"</code> (observed=<code>"<<pm.value("observedProcessCount",0)<<"</code>)</li>"
  <<"</ul></div>";

 if(r.contains("recommendedAdapters")&&r["recommendedAdapters"].is_array()&&!r["recommendedAdapters"].empty()){
  o<<"<div class=\"card\"><h2>Recommended Adapters</h2><table><thead><tr><th>Priority</th><th>Adapter</th><th>Applicability</th><th>Category</th><th>Rationale</th></tr></thead><tbody>";
  for(const auto& rec:r["recommendedAdapters"]){
   o<<"<tr><td>"<<rec.value("priority",0)<<"</td><td><code>"<<escapeHtml(strOr(rec,"adapterId"))<<"</code></td><td><code>"<<escapeHtml(strOr(rec,"applicability"))<<"</code></td><td><code>"<<escapeHtml(strOr(rec,"category"))<<"</code></td><td>"<<escapeHtml(strOr(rec,"rationale"))<<"</td></tr>";
  }
  o<<"</tbody></table></div>";
 }

 if(r.contains("behavioralObservation")&&r["behavioralObservation"].is_object()){
  const auto& bo=r["behavioralObservation"];
  o<<"<div class=\"card\"><h2>Behavioral Observation</h2><p>Status: <code>"<<escapeHtml(strOr(bo,"status"))<<"</code>";
  if(bo.contains("window")&&bo["window"].is_object()){
   const auto& w=bo["window"];
   o<<" | Integrity: <code>"<<escapeHtml(strOr(w,"integrity"))<<"</code> | Startup Covered: <code>"<<(w.value("startupCovered",false)?"true":"false")<<"</code> | Close Reason: <code>"<<escapeHtml(strOr(w,"closeReason"))<<"</code>";
  }
  if(bo.contains("tzEnvPresent")&&bo["tzEnvPresent"].is_boolean()){
   o<<" | TZ Env Present: <code>"<<(bo["tzEnvPresent"].get<bool>()?"true":"false")<<"</code>";
  }
  o<<"</p>";
  if(bo.contains("childPropagation")&&bo["childPropagation"].is_object()&&bo["childPropagation"].value("requested",false)){
   const auto& cp=bo["childPropagation"];
   o<<"<p><strong>Child Propagation</strong>: attempted=<code>"<<cp.value("attempted",0)<<"</code>, succeeded=<code>"<<cp.value("succeeded",0)<<"</code>, skipped=<code>"<<cp.value("skipped",0)<<"</code>";
   if(cp.contains("skipReasons")&&cp["skipReasons"].is_object()){
    const auto& sr=cp["skipReasons"];
    o<<" (cig=<code>"<<sr.value("cig",0)<<"</code>, crossArch=<code>"<<sr.value("crossArch",0)<<"</code>, tableFull=<code>"<<sr.value("tableFull",0)<<"</code>, other=<code>"<<sr.value("other",0)<<"</code>)";
   }
   o<<"</p>";
  }
  if(bo.contains("events")&&bo["events"].is_array()&&!bo["events"].empty()){
   std::map<std::pair<std::string,std::string>,std::size_t> counts;
   for(const auto& e:bo["events"]){
    const auto cm=e.value("callerModule",Json::object());
    const std::string caller=cm.value("status","")=="resolved"?cm.value("name","<unknown>"):"<unresolved>";
    counts[{e.value("api",""),caller}]++;
   }
   o<<"<h3>Observed API Calls ("<<bo["events"].size()<<")</h3><table><thead><tr><th>API</th><th>Caller Module</th><th>Count</th></tr></thead><tbody>";
   for(const auto& [k,cnt]:counts)o<<"<tr><td><code>"<<escapeHtml(k.first)<<"</code></td><td><code>"<<escapeHtml(k.second)<<"</code></td><td>"<<cnt<<"</td></tr>";
   o<<"</tbody></table>";
  }
  if(bo.contains("registryEvents")&&bo["registryEvents"].is_array()&&!bo["registryEvents"].empty()){
   o<<"<h3>Whitelisted Timezone Registry Accesses ("<<bo["registryEvents"].size()<<")</h3><table><thead><tr><th>Reg API</th><th>Key Path</th><th>Value Name</th><th>Caller Module</th></tr></thead><tbody>";
   for(const auto& e:bo["registryEvents"]){
    const auto cm=e.value("callerModule",Json::object());
    const std::string caller=cm.value("status","")=="resolved"?cm.value("name","<unknown>"):"<unresolved>";
    o<<"<tr><td><code>"<<escapeHtml(strOr(e,"regApi"))<<"</code></td><td><code>"<<escapeHtml(strOr(e,"keyPath"))<<"</code></td><td><code>"<<escapeHtml(strOr(e,"valueName","-"))<<"</code></td><td><code>"<<escapeHtml(caller)<<"</code></td></tr>";
   }
   o<<"</tbody></table>";
  }
  if(bo.contains("moduleLoads")&&bo["moduleLoads"].is_array()&&!bo["moduleLoads"].empty()){
   o<<"<h3>Observed Dynamic Module Loads ("<<bo["moduleLoads"].size()<<")</h3><table><thead><tr><th>Module</th><th>Path</th><th>Base Address</th><th>Size</th></tr></thead><tbody>";
   for(const auto& m:bo["moduleLoads"]){
    o<<"<tr><td><code>"<<escapeHtml(strOr(m,"name"))<<"</code></td><td><code>"<<escapeHtml(strOr(m,"path"))<<"</code></td><td><code>"<<escapeHtml(strOr(m,"baseAddress"))<<"</code></td><td>"<<m.value("size",static_cast<std::uint64_t>(0))<<"</td></tr>";
   }
   o<<"</tbody></table>";
  }
  o<<"</div>";
 }

 if(r.contains("capabilityResults")&&r["capabilityResults"].is_array()){
  o<<"<div class=\"card\"><h2>Capability Matrix</h2><table><thead><tr><th>Capability</th><th>Status</th><th>Availability</th><th>Origin</th><th>Evidence</th></tr></thead><tbody>";
  for(const auto& c:r["capabilityResults"]){
   o<<"<tr><td><code>"<<escapeHtml(strOr(c,"id"))<<"</code></td><td><code>"<<escapeHtml(strOr(c,"status"))<<"</code></td><td><code>"<<escapeHtml(strOr(c,"availability"))<<"</code></td><td><code>"<<escapeHtml(strOr(c,"origin"))<<"</code></td><td>"<<c.value("evidenceProduced",0)<<"</td></tr>";
  }
  o<<"</tbody></table></div>";
 }
 o<<"</body></html>\n";
 return o.str();
}

void writeTextOutput(const std::wstring& requestedPath,const std::string& content){
 const auto target=localPath(requestedPath);
 const auto parent=fs::path(target).parent_path();
 if(parent.empty())throw Error(6,"OUTPUT_PATH","output","Output parent directory required");
 auto held=protectPath(parent.wstring(),false);
 Handle h(CreateFileW(extended(target).c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL,nullptr));
 if(h.h==INVALID_HANDLE_VALUE)throw Error(6,"OUTPUT_OPEN","output","Cannot create new output file (never overwrites existing files)",GetLastError());
 std::size_t off=0;
 while(off<content.size()){
  DWORD w=0;const DWORD chunk=static_cast<DWORD>(std::min<std::size_t>(1024*1024,content.size()-off));
  if(!WriteFile(h.h,content.data()+off,chunk,&w,nullptr)||!w)throw Error(6,"OUTPUT_WRITE","output","Failed to write output file",GetLastError());
  off+=w;
 }
}
}
