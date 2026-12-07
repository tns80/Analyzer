#include "capability_report.h"
#include "trace_report_projection.h"
#include <algorithm>
#include <array>
#include <map>
#include <set>

namespace analyzer::capability {
#ifdef ANALYZER_TESTING
static CommonFault commonFault=CommonFault::none;
void testCommonFault(CommonFault value){commonFault=value;}
#endif
namespace {
struct Definition {const char* id;const char* source;const char* provider;std::vector<const char*> paths;};
const std::array<Definition,10> definitions={{
 {"static.file_identity","static","builtin",{"/application/path","/application/sha256","/application/identityStatus"}},
 {"static.pe_imports","static","builtin",{"/staticAnalysis/pe","/staticAnalysis/imports/normal"}},
 {"static.version_metadata","static","builtin",{"/application/fileVersion","/application/productName","/application/companyName","/application/metadataLanguage","/application/metadataProvenance"}},
 {"static.companion_metadata","static","builtin",{"/staticAnalysis/directory"}},
 {"derived.timezone_hints","derived","builtin",{"/framework","/timezoneSources","/timezoneSourceEvidence"}},
 {"runtime.process_snapshot","runtime","toolhelp_snapshot",{"/runtimeObservation/processes"}},
 {"runtime.module_snapshot","runtime","toolhelp_snapshot",{"/runtimeObservation/modules"}},
 {"derived.static_runtime_correlation","derived","builtin",{"/runtimeObservation/comparisons"}},
 {"trace.frida_native","trace","frida",{"/trace"}},
 {"trace.registry","trace",nullptr,{}}
}};
void require(bool condition,const char* message){if(!condition)throw std::invalid_argument(message);}
bool in(const Json& value,std::initializer_list<const char*> choices){return std::any_of(choices.begin(),choices.end(),[&](const char* x){return value==x;});}
void exact(const Json& value,std::initializer_list<const char*> keys){require(value.is_object()&&value.size()==keys.size(),"Closed object fields");for(const auto* key:keys)require(value.contains(key),"Missing report field");}
bool code(const std::string& value){return !value.empty()&&value.size()<=64&&std::all_of(value.begin(),value.end(),[](unsigned char c){return (c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_';});}
bool hex(const Json& value,const char* prefix=""){if(!value.is_string())return false;const auto s=value.get<std::string>(),p=std::string(prefix);return s.size()==p.size()+64&&s.starts_with(p)&&s.find_first_not_of("0123456789abcdef",p.size())==std::string::npos;}
std::string stage(const Json& r,const char* key){return r.at("analysis").at("stageStatus").value(key,"not_run");}
std::string mapped(const std::string& value){if(value=="complete"||value=="not_applicable")return "COMPLETE";if(value=="partial")return "PARTIAL";if(value=="failed")return "FAILED";if(value=="not_supported")return "NOT_SUPPORTED";return "UNAVAILABLE";}
std::string importsStatus(const Json& r){const auto pe=mapped(stage(r,"peHeaders")),imports=mapped(stage(r,"imports"));for(const auto* s:{"FAILED","NOT_SUPPORTED","UNAVAILABLE","PARTIAL"})if(pe==s||imports==s)return s;return "COMPLETE";}
bool staticBasis(const Json& r){const auto& pe=r.at("staticAnalysis").at("pe");return r.at("application").at("identityStatus")=="checked"&&hex(r.at("application").at("sha256"))&&
 pe.at("machine").is_number_integer()&&in(pe.at("format"),{"PE32","PE32+"})&&pe.at("isDll")==false&&
 in(r.at("staticAnalysis").at("imports").at("normal").at("status"),{"complete","partial"})&&
 in(stage(r,"fileIdentity"),{"complete"})&&in(stage(r,"peHeaders"),{"complete","partial"})&&in(stage(r,"imports"),{"complete","partial"});}
std::uint64_t ownership(const Json& r,std::size_t row){std::uint64_t count=0;
 for(const auto& e:r.at("evidence")){const auto source=e.value("source",""),method=e.value("method",""),kind=e.value("kind","");bool belongs=false;
  if(row==1)belongs=source=="static"&&(method=="pe_import"||method=="pe_header");
  if(row==2)belongs=source=="static"&&method=="version_resource";
  if(row==3)belongs=source=="static"&&method=="directory_metadata";
  if(row==5)belongs=source=="runtime"&&kind=="process_presence";
  if(row==6)belongs=source=="runtime"&&kind=="module_presence";
  if(row==8)belongs=source=="trace"&&kind=="api_entry_observed";
  if(belongs)++count;
 }return count;}
Request requestFrom(const Json& r){const auto mode=r.at("analysis").at("mode").get<std::string>();Request q;
 require(mode=="static"||mode=="static_runtime"||mode=="runtime_observation"||mode=="static_runtime_trace"||mode=="runtime_trace","Unknown revision5 mode");
 q.mode=mode=="static"?Request::Mode::analyze:mode.ends_with("trace")?Request::Mode::trace:Request::Mode::observe;
 q.staticRequested=mode=="static"||mode.starts_with("static_runtime");q.baselineRequested=!r.at("staticBaseline").is_null();return q;}
Json rows(const Json& r,const Request& q){Json out=Json::array();const auto& rt=r.at("runtimeObservation");const bool runtime=q.mode!=Request::Mode::analyze,trace=q.mode==Request::Mode::trace,base=!r.at("staticBaseline").is_null();
 for(std::size_t i=0;i<definitions.size();++i){const auto& d=definitions[i];const bool asked=i<=4?q.staticRequested:i<=6?runtime:i==7?q.staticRequested&&runtime:i==8?trace:false;
  std::string availability="NOT_ASSESSED",status="NOT_REQUESTED",origin="NONE";Json reason=nullptr,paths=Json::array(),limitations=Json::array();
  auto why=[&](const char* c,const char* m){reason={{"code",c},{"message",m}};};
  if(asked&&i<8){availability="AVAILABLE";origin=i==4||i==7?"DERIVED":"COLLECTED";
   if(i==0){status=mapped(stage(r,"fileIdentity"));if(base)status="COMPLETE";
    // The legacy Observer accepts no baseline on hash mismatch, but the current
    // disk verification really ran. Keep this failed acquisition COLLECTED.
    if(!base)for(const auto& diagnostic:r.at("diagnostics"))if(diagnostic.value("code","")=="BASELINE_IDENTITY_MISMATCH")status="FAILED";}
   if(i==1)status=importsStatus(r);
   if(i==2)status=mapped(stage(r,"versionMetadata"));
   if(i==3)status=mapped(stage(r,"directorySignatures"));
   if(i==4){const bool staticFailure=std::any_of(r.at("diagnostics").begin(),r.at("diagnostics").end(),[](const Json& d){return d.at("severity")=="error"&&d.at("stage")!="runtimeObservation"&&d.at("stage")!="trace";});
    const bool evaluated=base||(!staticFailure&&staticBasis(r)&&in(stage(r,"directorySignatures"),{"complete","partial"}));
    status=!evaluated?"UNAVAILABLE":base?mapped(r.at("staticBaseline").at("analysis").at("status").get<std::string>()):
      importsStatus(r)=="PARTIAL"||mapped(stage(r,"versionMetadata"))!="COMPLETE"||mapped(stage(r,"directorySignatures"))!="COMPLETE"?"PARTIAL":"COMPLETE";}
   if(i==5||i==6)status=mapped(rt.at("status").get<std::string>());
   if(i==7){const bool evaluated=staticBasis(r)&&(rt.at("status")=="complete"||rt.at("status")=="partial"||!rt.at("comparisons").empty());
    status=!evaluated?"UNAVAILABLE":rt.at("status")!="complete"||importsStatus(r)=="PARTIAL"?"PARTIAL":"COMPLETE";}
   if(base&&i>=1&&i<=4)origin="BASELINE_REUSED";
   if(status=="UNAVAILABLE"){availability="UNAVAILABLE";if(origin!="BASELINE_REUSED")origin="NONE";why(base&&i<=4?"BASELINE_STAGE_NOT_CAPTURED":"SOURCE_PREREQUISITE_FAILED","Requested source has no completed acquisition or derived result.");}
   else if(status=="NOT_SUPPORTED"){availability="NOT_SUPPORTED";if(origin!="BASELINE_REUSED")origin="NONE";why("SOURCE_NOT_SUPPORTED","Requested source is outside supported scope.");}
   else if(status=="FAILED")why(origin=="BASELINE_REUSED"?"BASELINE_CAPTURE_FAILED":"SOURCE_FAILED","Source failed; retained valid facts do not imply complete acquisition.");
   else if(status=="PARTIAL")why(origin=="BASELINE_REUSED"?"BASELINE_PARTIAL":"SOURCE_PARTIAL","Only the bounded retained result is available.");
   if(origin!="NONE")for(const auto* p:d.paths)paths.push_back(p);
  }
  if(i==8){availability="UNAVAILABLE";why(nativeDisabledReason,"Native execution is disabled by this release policy.");if(asked){status="UNAVAILABLE";paths.push_back("/trace");}
   limitations={"NATIVE_TRACE_UNAVAILABLE","NO_NATIVE_RECORDING","TIMEZONE_USAGE_NOT_VERIFIED"};}
  if(i==9){availability="NOT_IMPLEMENTED";why("REGISTRY_TRACE_NOT_IMPLEMENTED","Registry trace is not implemented or requested by these commands.");}
  out.push_back({{"id",d.id},{"source",d.source},{"provider",d.provider?Json(d.provider):Json(nullptr)},{"requested",asked},{"availability",availability},{"status",status},{"origin",origin},{"reason",reason},{"evidenceProduced",asked?ownership(r,i):0},{"outputPaths",paths},{"limitations",limitations}});
 }return out;}
std::string overall(const Json& r,const Json& capabilities){if(!reliableBasis(r))return "failed";for(const auto& c:capabilities)if(c.at("requested")==true&&c.at("status")!="COMPLETE")return "partial";return "complete";}
bool primaryIdentity(const Json& r){const auto& ds=r.at("diagnostics");if(ds.empty())return false;const auto c=ds.back().value("code","");return c=="BASELINE_IDENTITY_MISMATCH"||c=="TARGET_IDENTITY_MISMATCH"||c=="AMBIGUOUS_TARGET"||c=="IDENTITY_UNVERIFIED";}
void validateFacts(const Json& r){std::map<std::string,const Json*> facts,processes;std::set<std::string> eventIDs;
 exact(r.at("timezoneSources"),{"win32Api","registry","icu","java","node"});exact(r.at("timezoneSourceEvidence"),{"win32Api","registry","icu","java","node"});
 for(const auto& value:r.at("timezoneSources"))require(in(value,{"unknown","possible"}),"Timezone usage overclaim");
 require(r.at("framework").at("scoreMeaning")=="heuristic_not_probability"&&r.at("framework").at("confidence").is_number()&&r.at("framework").at("confidence").get<double>()>=0&&r.at("framework").at("confidence").get<double>()<=1,"Framework heuristic strength");
 for(const auto& e:r.at("evidence")){require(e.is_object()&&e.contains("id")&&e.at("id").is_string()&&e.contains("source"),"Invalid Evidence");const auto id=e.at("id").get<std::string>();require(facts.emplace(id,&e).second,"Duplicate Evidence ID");
  if(e.at("source")=="static"){require(hex(e.at("id"),"s:"),"Static ID format");require(id=="s:"+sha256(Json::array({r.at("application").at("sha256"),e.at("method"),e.at("artifact"),e.at("locator"),e.at("value")}).dump()),"Static hash/source mismatch");}
  else {require(e.at("source")=="runtime"&&in(e.at("kind"),{"process_presence","module_presence"}),"Native/unknown Evidence in disabled release");auto fact=e;fact.erase("id");require(id==runtimeEvidenceId(fact),"Runtime hash/source mismatch");require(e.at("meaning")=="snapshot_presence_only","Snapshot strength");}
 }
 const auto& rt=r.at("runtimeObservation");require(in(rt.at("status"),{"not_run","complete","partial","failed"}),"Runtime status");
 for(const auto& p:rt.at("processes")){const auto id=p.at("id").get<std::string>();require(p.at("pid").is_number_integer()&&p.at("pid").get<std::uint64_t>()>0&&p.at("pid").get<std::uint64_t>()<=UINT32_MAX&&trace::reportU64(p.at("creationTimeTicks"),false),"Runtime PID/ticks");
  require(id=="p:"+std::to_string(p.at("pid").get<std::uint32_t>())+":"+p.at("creationTimeTicks").get<std::string>(),"Runtime identity ID");
  const auto eid=p.at("evidenceId").get<std::string>();require(facts.contains(eid)&&facts.at(eid)->at("source")=="runtime"&&facts.at(eid)->at("kind")=="process_presence","Process Evidence reference");
  auto value=p;value.erase("evidenceId");require(facts.at(eid)->at("value")==value&&facts.at(eid)->at("subject").at("processId")==id,"Process fact linkage");
  require(processes.emplace(p.at("cycle").dump()+":"+id,&p).second,"Duplicate process cycle");}
 for(const auto& p:rt.at("processes"))if(!p.at("parentId").is_null()){const auto key=p.at("cycle").dump()+":"+p.at("parentId").get<std::string>();require(processes.contains(key),"Unresolved runtime parent");const auto& parent=*processes.at(key);require(parent.at("pid")==p.at("parentPid")&&runtimeParent(std::stoull(parent.at("creationTimeTicks").get<std::string>()),std::stoull(p.at("creationTimeTicks").get<std::string>())),"Runtime parent identity");}
 for(const auto& m:rt.at("modules")){require(processes.contains(m.at("cycle").dump()+":"+m.at("processId").get<std::string>()),"Orphan module");const auto eid=m.at("evidenceId").get<std::string>();require(facts.contains(eid)&&facts.at(eid)->at("source")=="runtime"&&facts.at(eid)->at("kind")=="module_presence","Module Evidence reference");auto value=m;value.erase("evidenceId");require(facts.at(eid)->at("value")==value,"Module fact linkage");require(m.at("architecture")=="unknown"&&m.at("architectureReason")=="MODULE_ARCHITECTURE_NOT_VERIFIED","Module architecture overclaim");}
 std::size_t runtimeCount=0;for(const auto& [id,e]:facts){(void)id;if(e->at("source")=="runtime")++runtimeCount;}
 require(runtimeCount==rt.at("processes").size()+rt.at("modules").size()&&runtimeCount==rt.at("events").size(),"Runtime count relation");
 for(const auto& e:rt.at("events")){const auto id=e.at("evidenceId").get<std::string>();require(facts.contains(id)&&facts.at(id)->at("source")=="runtime","Runtime event reference");require(eventIDs.insert(e.at("id").get<std::string>()).second,"Duplicate Runtime event");const auto& f=*facts.at(id);
  require(e.at("id")=="event:"+id&&e.at("type")== (f.at("kind")=="process_presence"?"process_observed":"module_observed")&&e.at("sessionId")==rt.at("sessionId")&&e.at("sessionId")==f.at("observation").at("sessionId")&&e.at("pid")==f.at("subject").at("pid")&&e.at("processId")==f.at("subject").at("processId")&&e.at("cycle")==f.at("observation").at("cycle"),"Runtime event lineage");}
 for(const auto& c:rt.at("comparisons")){const auto sid=c.at("staticEvidenceId").get<std::string>();require(facts.contains(sid)&&facts.at(sid)->at("source")=="static","Correlation static reference");require(in(c.at("status"),{"observed_module","not_observed","unknown"})&&in(c.at("matchKind"),{"exact_path","name_only"}),"Correlation strength");for(const auto& id:c.at("runtimeEvidenceIds")){require(facts.contains(id.get<std::string>())&&facts.at(id.get<std::string>())->at("source")=="runtime"&&facts.at(id.get<std::string>())->at("kind")=="module_presence","Correlation module reference");}
  exact(c,{"staticEvidenceId","status","matchKind","runtimeEvidenceIds"});const auto& e=*facts.at(sid);std::string candidate;
  if(e.value("key","")=="import_dll"||e.value("key","")=="delay_import_dll")candidate=e.at("value").value("dll","");
  else if(e.value("method","")=="directory_metadata"&&e.at("value").value("state","")=="present_file")candidate=utf8((fs::path(wide(r.at("application").at("path"))).parent_path()/wide(e.at("artifact"))).wstring());
  const auto end=lower(candidate).find(".dll");require(!candidate.empty()&&end!=std::string::npos&&end+4==candidate.size(),"Correlation source eligibility");
  const bool full=candidate.find('\\')!=std::string::npos||candidate.find('/')!=std::string::npos;
  require(c.at("matchKind")== (full?"exact_path":"name_only"),"Correlation identity strength changed");Json hits=Json::array();
  for(const auto& m:rt.at("modules")){if(full&&!m.at("pathReliable").get<bool>())continue;const auto target=wide(m.at(full?"path":"name").get<std::string>()),wanted=wide(candidate);if(CompareStringOrdinal(wanted.c_str(),-1,target.c_str(),-1,TRUE)==CSTR_EQUAL)hits.push_back(m.at("evidenceId"));}
  require(c.at("runtimeEvidenceIds")==hits,"Correlation matching references");
  require(c.at("status")== (!hits.empty()?"observed_module":rt.at("status")=="complete"?"not_observed":"unknown"),"Correlation result/coverage relation");}
 auto references=[&](auto&& self,const Json& v)->void{if(v.is_object())for(const auto& [key,x]:v.items()){if(key=="evidenceIds"){require(x.is_array(),"Evidence reference array");for(const auto& id:x)require(id.is_string()&&facts.contains(id.get<std::string>())&&facts.at(id.get<std::string>())->at("source")=="static","Static inference reference");}self(self,x);}else if(v.is_array())for(const auto& x:v)self(self,x);};references(references,r.at("framework"));
 for(const auto& [key,ids]:r.at("timezoneSourceEvidence").items()){(void)key;require(ids.is_array(),"Timezone references");for(const auto& id:ids)require(id.is_string()&&facts.contains(id.get<std::string>())&&facts.at(id.get<std::string>())->at("source")=="static","Timezone source mixing");}
 if(!r.at("staticBaseline").is_null()){const auto& base=r.at("staticBaseline");validateBaseline(base);for(const auto* key:{"framework","staticAnalysis","timezoneSources","timezoneSourceEvidence","processModel"})require(r.at(key)==base.at(key),"Baseline preserved field changed");std::size_t n=0;for(const auto& e:r.at("evidence"))if(e.at("source")=="static"){require(n<base.at("evidence").size()&&e==base.at("evidence").at(n++),"Baseline Evidence changed");}require(n==base.at("evidence").size(),"Baseline Evidence missing");require(r.at("application").at("sha256")==base.at("application").at("sha256"),"Baseline hash changed");}
}
}
bool reliableBasis(const Json& r){if(staticBasis(r))return true;for(const auto& e:r.at("evidence"))if(e.value("source","")=="runtime"&&e.value("kind","")=="process_presence")return true;return false;}
void projectReport(Result& out,const Request& q){
#ifdef ANALYZER_TESTING
 if(commonFault==CommonFault::producer)throw std::runtime_error("TEST_SEAM producer internal failure");
#endif
 auto& r=out.report;r["schemaRevision"]=5;r["capabilities"]["apiTrace"]=false;r["capabilities"]["registryTrace"]=false;
 r["analysis"]["mode"]=q.mode==Request::Mode::analyze?"static":q.mode==Request::Mode::observe?(q.staticRequested?"static_runtime":"runtime_observation"):(q.staticRequested?"static_runtime_trace":"runtime_trace");
 // A retained successful prefix cannot prove a negative after terminal failure.
 if(q.mode!=Request::Mode::analyze&&r.at("runtimeObservation").at("status")!="complete")
  for(auto& c:r["runtimeObservation"]["comparisons"])if(c.at("status")=="not_observed")c["status"]="unknown";
 r["capabilityResults"]=rows(r,q);r["analysis"]["status"]=overall(r,r.at("capabilityResults"));
#ifdef ANALYZER_TESTING
 if(commonFault==CommonFault::relation)r["capabilityResults"][0]["evidenceProduced"]=1;
#endif
}
Result disabledTrace(Result out,const ObserveOptions& o,trace::Scope scope,const trace::Limits& limits){Request q{Request::Mode::trace,!o.exe.empty()||!o.baseline.empty(),!o.baseline.empty()};
 auto& r=out.report;const bool preserveIdentity=out.exitCode==7&&primaryIdentity(r);const auto null=Json(nullptr);r["trace"]={{"specVersion",trace::specVersion},{"profile","tz-core-1"},{"status","unavailable"},{"sessionId",null},{"startedAt",null},{"completedAt",null},{"backend",null},
 {"selection",{{"rootProcessId",null},{"scope",scope==trace::Scope::root?"root":"existing-tree"},{"frozenAt",null},{"targets",Json::array()},{"excluded",Json::array()},{"childPropagation","disabled"}}},
 {"limits",{{"durationMs",limits.durationMs},{"maxEvents",limits.maxEvents},{"maxRawBytes",limits.maxRawBytes},{"maxTraceBytes",limits.maxTraceBytes},{"maxProcesses",limits.maxProcesses},{"prepareTimeoutMs",limits.prepareTimeoutMs},{"cleanupTimeoutMs",limits.cleanupTimeoutMs}}},
 {"recordingStartedAt",null},{"recordingEndedAt",null},{"bindings",Json::array()},{"events",Json::array()},{"aggregates",Json::array()},{"loss",null},
 {"cleanup",{{"status","not_run"},{"processIds",Json::array()},{"diagnosticCodes",Json::array()}}},
 {"diagnostics",Json::array({Json{{"code",nativeDisabledReason},{"severity","warning"},{"stage","prepare"},{"message","Native execution is disabled by release policy; no attach was attempted."},{"nativeError",null},{"processId",null},{"bindingId",null}}})},
 {"limitations",{"NATIVE_TRACE_UNAVAILABLE","NO_NATIVE_RECORDING","TIMEZONE_USAGE_NOT_VERIFIED"}}};
 r["traceFindings"]=Json::array();r["analysis"]["stageStatus"]["trace"]="unavailable";
 for(const auto& s:r.at("trace").at("limitations"))if(std::find(r["limitations"].begin(),r["limitations"].end(),s)==r["limitations"].end())r["limitations"].push_back(s);
 diagnostic(r,nativeDisabledReason,"warning","trace","Native execution disabled; no worker or attachment was started.");
 projectReport(out,q);if(out.exitCode==0||(out.exitCode==7&&!preserveIdentity))out.exitCode=8;validateReport(r);return out;}
std::uint64_t traceAdditionsBytes(const Json& r){require(r.contains("trace"),"Trace-only accounting");using trace::reportprojection::encodedBytes;
 std::uint64_t ds=2,n=0;for(const auto& d:r.at("diagnostics"))if(d.at("stage")=="trace")ds+=encodedBytes(d)+(n++?1:0);
 const Json analysis={{"mode",r.at("analysis").at("mode")},{"status",r.at("analysis").at("status")},{"durationMs",r.at("analysis").at("durationMs")},{"stageStatus",{{"trace",r.at("trace").at("status")},{"runtimeObservation",r.at("runtimeObservation").at("status")}}}};
 // Same trace-only charging categories as revision4, with revision5 common
 // additions included. No phantom limitationScopes field and no core payload.
 const std::pair<const char*,std::uint64_t> fields[]={
  {"trace",encodedBytes(r.at("trace"))},{"traceFindings",encodedBytes(r.at("traceFindings"))},
  {"evidence",2},{"diagnostics",ds},{"limitations",encodedBytes(r.at("trace").at("limitations"))},
  {"analysis",encodedBytes(analysis)},{"capabilityResults",encodedBytes(r.at("capabilityResults"))}};
 std::uint64_t bytes=2+std::size(fields)-1;for(const auto& [key,size]:fields)bytes+=encodedBytes(Json(key))+1+size;return bytes;}
bool traceAdditionsFit(std::uint64_t bytes){return bytes<=trace::reportprojection::appendedLimit;}
TraceCharge traceCharge(const Json& r){
 using trace::reportprojection::encodedBytes;
 // These common/nonterminal additions consume normal admission, never reserve.
 const auto normal=encodedBytes(Json{{"capabilityResults",r.at("capabilityResults")},{"evidence",Json::array()},{"traceFindings",r.at("traceFindings")}});
 const auto final=traceAdditionsBytes(r);require(final>=normal,"Trace charge partition");
 return {normal,final-normal};
}
bool traceChargeFits(const TraceCharge& charge){using namespace trace::reportprojection;
 return charge.normalBytes<=normalCeiling&&charge.terminalBytes<=terminalReserve&&charge.normalBytes<=appendedLimit-charge.terminalBytes;
}
void validateCapabilityResultsShape(const Json& values){
 require(values.is_array()&&values.size()==10,"Fixed ten capabilities");
 for(std::size_t i=0;i<10;++i){const auto& c=values.at(i);const auto& d=definitions[i];
  exact(c,{"id","source","provider","requested","availability","status","origin","reason","evidenceProduced","outputPaths","limitations"});
  require(c.at("id")==d.id&&c.at("source")==d.source&&c.at("provider")== (d.provider?Json(d.provider):Json(nullptr)),"Capability fixed identity");
  require(c.at("requested").is_boolean()&&in(c.at("availability"),{"AVAILABLE","UNAVAILABLE","NOT_SUPPORTED","NOT_IMPLEMENTED","NOT_ASSESSED"})&&in(c.at("status"),{"COMPLETE","PARTIAL","FAILED","UNAVAILABLE","NOT_SUPPORTED","NOT_IMPLEMENTED","NOT_REQUESTED"})&&in(c.at("origin"),{"COLLECTED","BASELINE_REUSED","DERIVED","NONE"}),"Capability enum types");
  require(c.at("evidenceProduced").is_number_unsigned()||(c.at("evidenceProduced").is_number_integer()&&c.at("evidenceProduced").get<std::int64_t>()>=0),"Capability count type");
  const auto& reason=c.at("reason");if(!reason.is_null()){exact(reason,{"code","message"});require(reason.at("code").is_string()&&code(reason.at("code")),"Reason code shape");require(reason.at("message").is_string(),"Reason string");const auto m=reason.at("message").get<std::string>();require(!m.empty()&&m.size()<=256,"Reason UTF8 byte bound");wide(m);}
  require(c.at("outputPaths").is_array()&&c.at("outputPaths").size()<=d.paths.size(),"Capability pointer bound");std::set<std::string> paths;
  for(const auto& p:c.at("outputPaths")){require(p.is_string()&&paths.insert(p.get<std::string>()).second,"Output pointer uniqueness");require(std::any_of(d.paths.begin(),d.paths.end(),[&](const char* allowed){return p==allowed;}),"Output pointer allowlist");}
  require(c.at("limitations").is_array()&&c.at("limitations").size()<=8,"Capability limitation bound");std::set<std::string> limits;
  for(const auto& l:c.at("limitations"))require(l.is_string()&&code(l.get<std::string>())&&limits.insert(l.get<std::string>()).second,"Capability limitation codes");
  if(c.at("requested")==false)require(c.at("status")=="NOT_REQUESTED"&&c.at("origin")=="NONE"&&c.at("evidenceProduced")==0&&c.at("outputPaths").empty(),"Unrequested result state");
  if(i==8)require(c.at("availability")=="UNAVAILABLE"&&c.at("origin")=="NONE"&&c.at("evidenceProduced")==0&&c.at("status")== (c.at("requested")==true?"UNAVAILABLE":"NOT_REQUESTED"),"Native release state");
  if(i==9)require(c.at("availability")=="NOT_IMPLEMENTED"&&c.at("requested")==false,"Registry release state");
 }
}
void validateReport(const Json& r){
#ifdef ANALYZER_TESTING
 if(commonFault==CommonFault::validator)throw std::runtime_error("TEST_SEAM validator internal failure");
#endif
 const auto q=requestFrom(r);const bool tr=q.mode==Request::Mode::trace;
 require(r.is_object(),"Report object");const auto shape=envelope(L"");require(r.size()==shape.size()+1+(tr?2:0),"Closed revision5 report fields");for(const auto& [key,v]:shape.items()){(void)v;require(r.contains(key),"Missing common report field");}
 require(r.at("schemaVersion")==1&&r.at("schemaRevision")==5&&r.at("analyzerVersion")=="0.3.0"&&r.at("rulesetVersion")=="0.1-r2","Revision5 dispatch");
 require(r.at("capabilities")==Json{{"staticAnalysis",true},{"runtimeAnalysis",true},{"apiTrace",false},{"registryTrace",false}},"Release support metadata");
 validateFacts(r);const auto expected=rows(r,q);const auto& values=r.at("capabilityResults");validateCapabilityResultsShape(values);
 for(std::size_t i=0;i<10;++i){const auto& c=values.at(i);exact(c,{"id","source","provider","requested","availability","status","origin","reason","evidenceProduced","outputPaths","limitations"});
  for(const auto* key:{"id","source","provider","requested","availability","status","origin","evidenceProduced","outputPaths"})require(c.at(key)==expected.at(i).at(key),"Capability request/status/provenance/count/pointer mismatch");
  const auto& reason=c.at("reason");if(expected.at(i).at("reason").is_null())require(reason.is_null(),"Unexpected capability reason");else {exact(reason,{"code","message"});require(reason.at("code")==expected.at(i).at("reason").at("code")&&reason.at("code").is_string()&&code(reason.at("code")),"Capability reason code");require(reason.at("message").is_string(),"Reason string");const auto message=reason.at("message").get<std::string>();require(!message.empty()&&message.size()<=256,"Reason UTF8 byte bound");wide(message);}
  require(c.at("limitations").is_array()&&c.at("limitations").size()<=8,"Capability limitation bound");std::set<std::string> codes;for(const auto& limit:c.at("limitations")){require(limit.is_string()&&code(limit.get<std::string>())&&codes.insert(limit.get<std::string>()).second,"Capability limitation codes");}
  for(const auto& required:expected.at(i).at("limitations"))require(codes.contains(required.get<std::string>()),"Required capability limitation missing");
  std::set<std::string> paths;for(const auto& p:c.at("outputPaths")){require(p.is_string()&&paths.insert(p.get<std::string>()).second,"Output pointer uniqueness");require(r.contains(Json::json_pointer(p.get<std::string>())),"Unresolved output pointer");}
 }
 require(r.at("analysis").at("status")==overall(r,expected),"Report completeness/basis mismatch");
 if(!q.staticRequested)require(std::none_of(r.at("evidence").begin(),r.at("evidence").end(),[](const Json& e){return e.at("source")=="static";}),"Unrequested static facts");
 if(q.mode==Request::Mode::analyze)require(r.at("runtimeObservation").at("status")=="not_run"&&r.at("runtimeObservation").at("events").empty(),"Unrequested Observer facts");
 if(tr){const auto& t=r.at("trace");exact(t,{"specVersion","profile","status","sessionId","startedAt","completedAt","backend","selection","limits","recordingStartedAt","recordingEndedAt","bindings","events","aggregates","loss","cleanup","diagnostics","limitations"});
  require(t.at("specVersion")==trace::specVersion&&t.at("profile")=="tz-core-1"&&t.at("status")=="unavailable","Disabled trace status");for(const auto* key:{"sessionId","startedAt","completedAt","backend","recordingStartedAt","recordingEndedAt","loss"})require(t.at(key).is_null(),"Invented native session/loss");
  for(const auto* key:{"bindings","events","aggregates"})require(t.at(key)==Json::array(),"Invented native facts");require(r.at("traceFindings")==Json::array(),"Invented native findings");
  exact(t.at("selection"),{"rootProcessId","scope","frozenAt","targets","excluded","childPropagation"});const auto& s=t.at("selection");require(s.at("rootProcessId").is_null()&&s.at("frozenAt").is_null()&&s.at("targets")==Json::array()&&s.at("excluded")==Json::array()&&s.at("childPropagation")=="disabled"&&in(s.at("scope"),{"root","existing-tree"}),"Invented native freeze");
  require(t.at("cleanup")==Json{{"status","not_run"},{"processIds",Json::array()},{"diagnosticCodes",Json::array()}},"Invented native cleanup");
  const auto& l=t.at("limits");exact(l,{"durationMs","maxEvents","maxRawBytes","maxTraceBytes","maxProcesses","prepareTimeoutMs","cleanupTimeoutMs"});require(l.at("durationMs").is_number_integer()&&l.at("durationMs").get<std::uint64_t>()>=1&&l.at("durationMs").get<std::uint64_t>()<=30000&&l.at("maxEvents").is_number_integer()&&l.at("maxEvents").get<std::uint64_t>()>=1&&l.at("maxEvents").get<std::uint64_t>()<=20000,"Trace request bounds");
  require(l.at("maxRawBytes")==16*1024*1024&&l.at("maxTraceBytes")==50331648&&l.at("maxProcesses")==16&&l.at("prepareTimeoutMs")==10000&&l.at("cleanupTimeoutMs")==3000,"Frozen trace resource metadata");
  require(t.at("limitations")==Json::array({"NATIVE_TRACE_UNAVAILABLE","NO_NATIVE_RECORDING","TIMEZONE_USAGE_NOT_VERIFIED"}),"Disabled trace limitations");require(t.at("diagnostics").is_array()&&t.at("diagnostics").size()==1,"Disabled diagnostics cardinality");
  const auto& d=t.at("diagnostics").at(0);exact(d,{"code","severity","stage","message","nativeError","processId","bindingId"});require(d.at("code")==nativeDisabledReason&&d.at("severity")=="warning"&&d.at("stage")=="prepare"&&d.at("nativeError").is_null()&&d.at("processId").is_null()&&d.at("bindingId").is_null(),"Disabled reason/history mixing");
  require(traceChargeFits(traceCharge(r)),"Trace normal/terminal/appended limit");
 }
}
}
