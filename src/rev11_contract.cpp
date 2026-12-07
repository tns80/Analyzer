#include "rev11_contract.h"
#include "capability_report.h"
#include "trace_report.h"
#include "trace_report_projection.h"
#include <algorithm>
#include <map>
#include <set>
#include <limits>
namespace analyzer::rev11 {
namespace {
void need(bool x,const char* m){if(!x)throw std::invalid_argument(m);}
void closed(const Json& x,std::initializer_list<const char*> keys){need(x.is_object()&&x.size()==keys.size(),"Closed revision11 fields");for(auto k:keys)need(x.contains(k),"Missing revision11 field");}
bool choice(const Json& v,std::initializer_list<const char*> a){return std::any_of(a.begin(),a.end(),[&](const char* s){return v==s;});}
bool hash(const Json& v,const char* prefix=""){if(!v.is_string())return false;auto s=v.get<std::string>(),p=std::string(prefix);return s.size()==p.size()+64&&s.starts_with(p)&&s.find_first_not_of("0123456789abcdef",p.size())==s.npos;}
std::uint64_t number(const Json& x,std::uint64_t max=UINT64_MAX){need(x.is_number_integer(),"Integer required");if(x.is_number_integer()&&!x.is_number_unsigned())need(x.get<std::int64_t>()>=0,"Negative integer");auto n=x.get<std::uint64_t>();need(n<=max,"Integer bound");return n;}
std::uint64_t ticks(const Json& x){need(x.is_string(),"Ticks must be strings");auto s=x.get<std::string>();need(!s.empty()&&s.size()<=20&&(s=="0"||s.front()!='0'),"Canonical ticks");std::uint64_t n=0;for(auto c:s){need(c>='0'&&c<='9',"Decimal ticks");need(n<=(UINT64_MAX-static_cast<unsigned>(c-'0'))/10,"Tick overflow");n=n*10+static_cast<unsigned>(c-'0');}return n;}
void textBound(const Json& x,std::size_t limit){need(x.is_string()&&!x.get_ref<const std::string&>().empty()&&x.get_ref<const std::string&>().size()<=limit,"Bounded UTF8");wide(x.get<std::string>());}
const char* entryName(Request::Entry e){switch(e){case Request::Entry::analyze:return "analyze";case Request::Entry::observe:return "observe";case Request::Entry::trace:return "trace";case Request::Entry::run:return "run";}throw std::invalid_argument("Entry");}
const char* inputName(Request::Input i){switch(i){case Request::Input::exe:return "exe";case Request::Input::pid:return "pid";case Request::Input::baseline:return "baseline";}throw std::invalid_argument("Input");}
bool staticRequested(const Request& q){return q.entry==Request::Entry::analyze||q.entry==Request::Entry::run||q.input!=Request::Input::pid;}
bool behaviorRequested(const Request& q){return q.entry==Request::Entry::trace||q.entry==Request::Entry::run;}
void requestCheck(const Request& q){need(q.input!=Request::Input::pid||q.pidSelected,"PID input needs explicit selector");need((q.entry!=Request::Entry::analyze&&q.entry!=Request::Entry::run)||q.input==Request::Input::exe,"Entry input mismatch");need(q.entry!=Request::Entry::analyze||!q.pidSelected,"Analyze PID unsupported");need(q.entry!=Request::Entry::run||!q.pidSelected,"Run existing PID unsupported");}
Request requestFrom(const Json& r){const auto& x=r.at("request");closed(x,{"entry","input","pidSelected"});need(x.at("pidSelected").is_boolean(),"PID selector type");Request q;auto e=x.at("entry"),i=x.at("input");need(choice(e,{"analyze","observe","trace","run"})&&choice(i,{"exe","pid","baseline"}),"Request enum");q.entry=e=="analyze"?Request::Entry::analyze:e=="observe"?Request::Entry::observe:e=="trace"?Request::Entry::trace:Request::Entry::run;q.input=i=="exe"?Request::Input::exe:i=="pid"?Request::Input::pid:Request::Input::baseline;q.pidSelected=x.at("pidSelected");requestCheck(q);return q;}
ExitFacts readExit(const Json& x){closed(x,{"argument","input","internal","output","observe"});for(auto k:{"argument","internal","output","observe"})need(x.at(k).is_boolean(),"Exit flag");auto n=number(x.at("input"),7);need(n==0||n==3||n==4||n==7,"Input exit class");return {x.at("argument"),static_cast<int>(n),x.at("internal"),x.at("output"),x.at("observe")};}
Json exitValue(const ExitFacts& f){return {{"argument",f.argument},{"input",f.input},{"internal",f.internal},{"output",f.output},{"observe",f.observe}};}
Result basicView(const Json& r,const Request& q){
 Result b{r,0};auto& x=b.report;x.erase("request");x.erase("behavioralObservation");x.erase("trace");x.erase("traceFindings");
 x["evidence"].erase(std::remove_if(x["evidence"].begin(),x["evidence"].end(),[](const Json& e){return e.value("source","")=="trace";}),x["evidence"].end());
 x["analysis"].erase("exitCode");x["analysis"].erase("exitFacts");x["analysis"]["stageStatus"].erase("behavioralObservation");x["analysis"]["stageStatus"].erase("trace");
 x["diagnostics"].erase(std::remove_if(x["diagnostics"].begin(),x["diagnostics"].end(),[](const Json& d){return d.value("stage","")=="behavioralObservation";}),x["diagnostics"].end());
 x["limitations"].erase(std::remove(x["limitations"].begin(),x["limitations"].end(),Json("KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE")),x["limitations"].end());
 if(!x["staticBaseline"].is_null())x["processModel"]=x["staticBaseline"]["processModel"];
 else x["processModel"]={{"type","unknown"}};
 x["recommendedAdapters"]=Json::array();
 x["rulesetVersion"]="0.1-r2";
 x["analyzerVersion"]="0.3.0";x["schemaRevision"]=5;
 capability::projectReport(b,{q.entry==Request::Entry::analyze?capability::Request::Mode::analyze:capability::Request::Mode::observe,staticRequested(q),q.input==Request::Input::baseline});
 capability::validateReport(x);return b;
}
bool completeCloseReason(const Json& v){return choice(v,{"duration_elapsed","target_exited","user_stop"});}
bool registryComplete(const Json& b){
 const auto& rf=b.at("registryFindings");
 if(!rf.at("requested").get<bool>())return true;
 if(b.at("registryLoss").is_null())return false;
 const auto& rl=b.at("registryLoss");
 return rl.at("droppedKnown")==0&&rl.at("lossUnknown")==false&&rl.at("produced")==rl.at("consumed")&&rl.at("consumed")==rl.at("retained");
}
bool observationComplete(const Json& b){if(b.at("window").is_null()||b.at("loss").is_null()||b.at("process").is_null()||b.at("backend").is_null()||b.at("session").is_null())return false;
 const auto& w=b.at("window");const auto& l=b.at("loss");const auto& c=b.at("cleanup");
 return w.at("ready")==true&&w.at("gate")=="closed"&&!w.at("openedQpc").is_null()&&!w.at("closedQpc").is_null()&&w.at("inflight")==0&&w.at("quiescence")=="confirmed"&&w.at("drain")=="confirmed"&&w.at("counterConsistency")==true&&w.at("integrity")=="complete"&&completeCloseReason(w.at("closeReason"))&&l.at("droppedKnown")==0&&l.at("lossUnknown")==false&&l.at("produced")==l.at("consumed")&&l.at("consumed")==l.at("retained")&&registryComplete(b)&&c.at("status")=="confirmed"&&c.at("targetExited")==true&&c.at("resourcesReleased")==true;
}
Json behaviorRow(const Json& b,bool asked,bool eligible,Request::Entry entry,std::uint64_t count){
 auto status=asked?(b.at("status")=="complete"?"COMPLETE":b.at("status")=="partial"?"PARTIAL":b.at("status")=="failed"?"FAILED":"UNAVAILABLE"):"NOT_REQUESTED";
 auto availability=asked?(b.at("status")=="unavailable"?"UNAVAILABLE":"AVAILABLE"):(eligible?"AVAILABLE":"UNAVAILABLE");
 const bool collected=asked&&b.at("status")!="unavailable";
 const bool startupCovered=!b.at("window").is_null()&&b.at("window").value("startupCovered",false);
 const bool childProp=b.at("childPropagation").value("requested",false);
 Json reason=nullptr;if(asked&&std::string(status)!="COMPLETE")reason={{"code",entry==Request::Entry::trace?"BEHAVIORAL_OBSERVATION_REQUIRES_RUN":b.at("status")=="unavailable"?"BEHAVIORAL_PRODUCER_NOT_IMPLEMENTED":b.at("status")=="failed"?"BEHAVIORAL_SOURCE_FAILED":"BEHAVIORAL_WINDOW_INCOMPLETE"},{"message",entry==Request::Entry::trace?"Behavioral observation requires the run entry; no target was launched.":"Only verified facts are retained; behavioral completion is not established."}};
 Json limitations=Json::array({childProp?"BOUNDED_CHILD_PROPAGATION":"ROOT_ONLY",startupCovered?"LOADER_PRE_ATTACH_NOT_COVERED":"STARTUP_NOT_COVERED","NON_ADVERSARIAL_TARGET","KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE"});
 return {{"id","runtime.timezone_api_observation"},{"source","trace"},{"provider","detours"},{"requested",asked},{"availability",availability},{"status",status},{"origin",collected?"COLLECTED":"NONE"},{"reason",reason},{"evidenceProduced",asked?count:0},{"outputPaths",asked?Json::array({"/behavioralObservation"}):Json::array()},{"limitations",limitations}};
}
Json registryRow(const Json& b,bool eligible,Request::Entry entry){
 const bool asked=b.at("registryFindings").value("requested",false);
 auto status=asked?(b.at("status")=="complete"?"COMPLETE":b.at("status")=="partial"?"PARTIAL":b.at("status")=="failed"?"FAILED":"UNAVAILABLE"):"NOT_REQUESTED";
 auto availability=asked?(b.at("status")=="unavailable"?"UNAVAILABLE":"AVAILABLE"):(eligible?"AVAILABLE":"UNAVAILABLE");
 const bool collected=asked&&b.at("status")!="unavailable";
 Json reason=nullptr;
 if(asked&&std::string(status)!="COMPLETE")reason={{"code",entry==Request::Entry::trace?"BEHAVIORAL_OBSERVATION_REQUIRES_RUN":b.at("status")=="unavailable"?"BEHAVIORAL_PRODUCER_NOT_IMPLEMENTED":b.at("status")=="failed"?"BEHAVIORAL_SOURCE_FAILED":"BEHAVIORAL_WINDOW_INCOMPLETE"},{"message","Only verified whitelisted timezone registry facts are retained."}};
 Json limitations=Json::array({"WHITELISTED_TIMEZONE_KEYS_ONLY","NO_REGISTRY_VALUE_DATA_READ","NON_ADVERSARIAL_TARGET"});
 return {{"id","trace.registry"},{"source","trace"},{"provider","detours"},{"requested",asked},{"availability",availability},{"status",status},{"origin",collected?"COLLECTED":"NONE"},{"reason",reason},{"evidenceProduced",asked?static_cast<std::uint64_t>(b.at("registryEvents").size()):0},{"outputPaths",asked?Json::array({"/behavioralObservation/registryEvents"}):Json::array()},{"limitations",limitations}};
}
Json findings(const Json& b){
 Json out=Json::array();
 std::set<std::string> attachedCore;
 for(const auto& a:b.at("attachedCoreApis"))attachedCore.insert(a.get<std::string>());
 const bool complete=b.at("status")=="complete"&&observationComplete(b);
 for(const auto& api:b.at("profile").at("apis")){
  Json ids=Json::array();for(const auto& e:b.at("events"))if(e.at("api")==api)ids.push_back(e.at("evidenceId"));
  const bool hooked=attachedCore.count(api.get<std::string>())>0;
  out.push_back({{"api",api},{"status",!ids.empty()?"observed":(hooked&&complete)?"not_observed_in_window":"unknown"},{"evidenceIds",ids}});
 }
 for(const auto& api:b.at("extendedApis").at("attachedApis")){
  Json ids=Json::array();for(const auto& e:b.at("events"))if(e.at("api")==api)ids.push_back(e.at("evidenceId"));
  out.push_back({{"api",api},{"status",!ids.empty()?"observed":complete?"not_observed_in_window":"unknown"},{"evidenceIds",ids}});
 }
 return out;
}
Json regFindings(const Json& b){
 const bool req=b.at("registryFindings").value("requested",false);
 if(!req)return {{"requested",false},{"status","not_requested"},{"observedKeys",Json::array()},{"evidenceIds",Json::array()}};
 std::set<std::string> keys;Json ids=Json::array();
 for(const auto& e:b.at("registryEvents")){keys.insert(e.at("keyPath").get<std::string>());ids.push_back(e.at("evidenceId"));}
 Json keyArr=Json::array();for(const auto& k:keys)keyArr.push_back(k);
 const char* st=!ids.empty()?"observed":(b.at("status")=="complete"&&observationComplete(b))?"not_observed_in_window":"unknown";
 return {{"requested",true},{"status",st},{"observedKeys",keyArr},{"evidenceIds",ids}};
}
void callerShape(const Json& cm){
 closed(cm,{"status","name","path","moduleEvidenceId","reason"});
 need(choice(cm.at("status"),{"resolved","unresolved"}),"Caller status");
 if(cm.at("status")=="resolved"){
  textBound(cm.at("name"),260);textBound(cm.at("path"),4096);
  need(hash(cm.at("moduleEvidenceId"),"r:")||hash(cm.at("moduleEvidenceId"),"t:"),"Caller module evidence ID");
  need(cm.at("reason").is_null(),"Resolved caller reason");
 }else{
  need(cm.at("name").is_null()&&cm.at("path").is_null()&&cm.at("moduleEvidenceId").is_null(),"Unresolved caller fields");
  need(choice(cm.at("reason"),{"ADDRESS_NOT_IN_OBSERVED_MODULES","RETURN_ADDRESS_UNAVAILABLE","MODULE_SNAPSHOT_UNAVAILABLE"}),"Unresolved caller reason");
 }
}
void lossShape(const Json& l,std::size_t retainedCount,std::uint64_t limit,const Json& b){
 closed(l,{"produced","consumed","retained","droppedKnown","queueLoss","contentionLoss","discardedKnown","lossUnknown"});
 for(auto k:{"produced","consumed","droppedKnown","queueLoss","contentionLoss","discardedKnown"})number(l.at(k));
 number(l.at("retained"),limit);need(l.at("lossUnknown").is_boolean(),"Loss flag");need(l.at("retained")==retainedCount,"Retained count");
 auto q=number(l.at("queueLoss")),t=number(l.at("contentionLoss")),d=number(l.at("discardedKnown"));
 need(q<=UINT64_MAX-t&&q+t<=UINT64_MAX-d&&number(l.at("droppedKnown"))==q+t+d,"Loss sum");
 if(!l.at("lossUnknown").get<bool>()&&!b.at("window").is_null()&&b.at("window").at("counterConsistency")==true){
  auto con=number(l.at("consumed"));need(con>=d&&con-d==number(l.at("retained")),"Consumption count");
  need(con<=UINT64_MAX-q-t&&number(l.at("produced"))==con+q+t,"Production count");
 }
}
void observationShape(const Json& b){
 closed(b,{"status","session","backend","profile","attachedCoreApis","extendedApis","tzEnvPresent","process","processes","moduleLoads","childPropagation","window","events","loss","findings","registryEvents","registryLoss","registryFindings","cleanup"});
 need(choice(b.at("status"),{"not_run","unavailable","failed","partial","complete"}),"Behavior status");
 need(b.at("tzEnvPresent").is_boolean(),"tzEnvPresent boolean");
 const auto& prof=b.at("profile");closed(prof,{"id","apis","extendedApis","registryApis"});need(prof.at("id")==profileId,"Fixed profile");
 Json names=Json::array();for(const auto* name:coreApis)names.push_back(name);need(prof.at("apis")==names,"Fixed core API list");
 Json enames=Json::array();for(const auto* name:extendedApis)enames.push_back(name);need(prof.at("extendedApis")==enames,"Fixed extended API list");
 Json rnames=Json::array();for(const auto* name:regApis)rnames.push_back(name);need(prof.at("registryApis")==rnames,"Fixed Reg API list");
 const auto& ac=b.at("attachedCoreApis");need(ac.is_array()&&ac.size()<=coreApis.size(),"Attached core APIs array");
 std::set<std::string> seenCore;
 for(const auto& a:ac){need(a.is_string(),"Attached core API string");const auto s=a.get<std::string>();need(std::find(coreApis.begin(),coreApis.end(),s)!=coreApis.end(),"Unknown attached core API");need(seenCore.insert(s).second,"Duplicate attached core API");}
 const auto& ext=b.at("extendedApis");closed(ext,{"requested","attachedApis"});
 need(ext.at("requested").is_boolean()&&ext.at("attachedApis").is_array()&&ext.at("attachedApis").size()<=extendedApis.size(),"Extended API state");
 if(!ext.at("requested").get<bool>())need(ext.at("attachedApis").empty(),"Unrequested extended APIs");
 for(const auto& a:ext.at("attachedApis"))need(a.is_string()&&std::find(extendedApis.begin(),extendedApis.end(),a.get<std::string>())!=extendedApis.end(),"Unknown attached extended API");
 need(b.at("events").is_array()&&b.at("events").size()<=maxEvents&&b.at("findings").is_array()&&b.at("findings").size()<=allApis.size(),"Behavior array bounds");
 need(b.at("registryEvents").is_array()&&b.at("registryEvents").size()<=maxRegEvents,"Registry events bound");
 need(b.at("processes").is_array()&&b.at("processes").size()<=maxProcesses,"Processes bound");
 need(b.at("moduleLoads").is_array()&&b.at("moduleLoads").size()<=maxModuleLoads,"ModuleLoads bound");
 const auto& cp=b.at("childPropagation");closed(cp,{"requested","maxProcesses","attempted","succeeded","skipped","skipReasons"});
 need(cp.at("requested").is_boolean()&&number(cp.at("maxProcesses"))==maxProcesses,"childPropagation fields");
 const auto skipped=number(cp.at("skipped"));
 number(cp.at("attempted"));number(cp.at("succeeded"));
 const auto& sr=cp.at("skipReasons");closed(sr,{"cig","crossArch","tableFull","other"});
 const auto sCig=number(sr.at("cig")),sArch=number(sr.at("crossArch")),sFull=number(sr.at("tableFull")),sOther=number(sr.at("other"));
 need(sCig<=UINT64_MAX-sArch&&sCig+sArch<=UINT64_MAX-sFull&&sCig+sArch+sFull<=UINT64_MAX-sOther&&skipped==sCig+sArch+sFull+sOther,"childPropagation skipReasons sum");
 const auto& rf=b.at("registryFindings");closed(rf,{"requested","status","observedKeys","evidenceIds"});
 need(rf.at("requested").is_boolean()&&choice(rf.at("status"),{"not_requested","observed","not_observed_in_window","unknown"})&&rf.at("observedKeys").is_array()&&rf.at("evidenceIds").is_array(),"Registry findings shape");
 if(!rf.at("requested").get<bool>())need(rf.at("status")=="not_requested"&&b.at("registryEvents").empty()&&b.at("registryLoss").is_null(),"Unrequested registry facts");
 const auto& c=b.at("cleanup");closed(c,{"status","targetExited","resourcesReleased","jobObjectBound"});
 need(choice(c.at("status"),{"not_run","confirmed","unconfirmed"})&&c.at("targetExited").is_boolean()&&c.at("resourcesReleased").is_boolean()&&c.at("jobObjectBound").is_boolean(),"Cleanup shape");
 if(c.at("status")=="confirmed")need(c.at("targetExited")==true&&c.at("resourcesReleased")==true,"False cleanup confirmed");
 if(c.at("status")=="not_run")need(c.at("targetExited")==false&&c.at("resourcesReleased")==false&&c.at("jobObjectBound")==false,"False cleanup not_run");
 if(!b.at("session").is_null()){textBound(b.at("session"),64);auto s=b.at("session").get<std::string>();need(s.size()==41&&s.starts_with("behavior:")&&s.find_first_not_of("0123456789abcdef",9)==s.npos,"Session nonce");}
 if(!b.at("backend").is_null()){const auto& d=b.at("backend");closed(d,{"id","provider","version","commit","architecture","buildId","dllSha256"});need(d.at("provider")=="detours"&&d.at("version")=="4.0.1"&&d.at("commit")=="e4bfd6b03e50de46b47abfbd1e46b384f0c5f833"&&choice(d.at("architecture"),{"x64","x86"})&&hash(d.at("buildId"))&&hash(d.at("dllSha256")),"Backend identity");auto f=d;f.erase("id");need(d.at("id")=="detours:"+sha256(f.dump()),"Backend descriptor hash");}
 if(!b.at("process").is_null()){const auto& p=b.at("process");closed(p,{"processId","pid","creationTimeTicks","architecture","imagePath","applicationSha256","processEvidenceId"});auto pid=number(p.at("pid"),MAXDWORD);need(pid>0&&ticks(p.at("creationTimeTicks"))>0,"Process tuple");need(p.at("processId")=="p:"+std::to_string(pid)+":"+p.at("creationTimeTicks").get<std::string>()&&choice(p.at("architecture"),{"x64","x86"})&&hash(p.at("applicationSha256"))&&hash(p.at("processEvidenceId"),"t:"),"Process identity");textBound(p.at("imagePath"),4096);}
 for(const auto& pr:b.at("processes")){
  closed(pr,{"processId","pid","parentPid","creationTimeTicks","architecture","role","imagePath","applicationSha256","ready","processEvidenceId"});
  auto pid=number(pr.at("pid"),MAXDWORD);number(pr.at("parentPid"),MAXDWORD);need(pid>0&&ticks(pr.at("creationTimeTicks"))>0,"Tracked process tuple");
  need(pr.at("processId")=="p:"+std::to_string(pid)+":"+pr.at("creationTimeTicks").get<std::string>()&&choice(pr.at("architecture"),{"x64","x86"})&&choice(pr.at("role"),{"root","child"})&&pr.at("ready").is_boolean()&&hash(pr.at("processEvidenceId"),"t:"),"Tracked process fields");
  if(!pr.at("imagePath").is_null())textBound(pr.at("imagePath"),4096);
  if(!pr.at("applicationSha256").is_null())need(hash(pr.at("applicationSha256")),"Tracked process hash");
 }
 if(!b.at("window").is_null()){const auto& w=b.at("window");closed(w,{"id","ready","gate","openedQpc","closedQpc","inflight","quiescence","drain","counterConsistency","integrity","startupCovered","closeReason"});
  textBound(w.at("id"),80);need(w.at("id")==b.at("session").get<std::string>()+":window:1","Window session");
  need(w.at("ready").is_boolean()&&w.at("counterConsistency").is_boolean()&&w.at("startupCovered").is_boolean()&&choice(w.at("gate"),{"not_opened","open","closed"})&&choice(w.at("quiescence"),{"confirmed","unconfirmed"})&&choice(w.at("drain"),{"confirmed","unconfirmed"})&&choice(w.at("integrity"),{"complete","incomplete"})&&choice(w.at("closeReason"),{"not_opened","duration_elapsed","target_exited","user_stop","event_limit_reached","cancelled","failed"}),"Window enums");
  number(w.at("inflight"),MAXDWORD);
  if(!w.at("openedQpc").is_null())need(ticks(w.at("openedQpc"))>0&&w.at("ready")==true&&w.at("gate")!="not_opened","Open without ready");
  if(!w.at("closedQpc").is_null())need(!w.at("openedQpc").is_null()&&ticks(w.at("closedQpc"))>=ticks(w.at("openedQpc"))&&w.at("gate")=="closed","Close without open");
  if(w.at("gate")=="not_opened")need(w.at("openedQpc").is_null()&&w.at("closedQpc").is_null()&&w.at("startupCovered")==false&&choice(w.at("closeReason"),{"not_opened","failed"}),"Not opened window");
  if(w.at("gate")=="open")need(!w.at("openedQpc").is_null()&&w.at("closedQpc").is_null(),"Open window boundaries");
  if(w.at("gate")=="closed")need(!w.at("openedQpc").is_null()&&!w.at("closedQpc").is_null()&&w.at("closeReason")!="not_opened","Closed window boundaries");
  if(w.at("startupCovered")==true)need(w.at("ready")==true&&!w.at("openedQpc").is_null(),"Startup coverage without open");
 }
 if(!b.at("loss").is_null())lossShape(b.at("loss"),b.at("events").size(),maxEvents,b);
 if(!b.at("registryLoss").is_null())lossShape(b.at("registryLoss"),b.at("registryEvents").size(),maxRegEvents,b);
 if(b.at("status")=="not_run"||b.at("status")=="unavailable"){for(auto k:{"session","backend","process","window","loss","registryLoss"})need(b.at(k).is_null(),"Unexecuted behavioral state");need(b.at("attachedCoreApis").empty()&&b.at("processes").empty()&&b.at("moduleLoads").empty()&&b.at("events").empty()&&b.at("findings").empty()&&b.at("registryEvents").empty()&&b.at("tzEnvPresent")==false&&c.at("status")=="not_run","Unexecuted facts");}
 else need(!b.at("session").is_null()&&!b.at("backend").is_null(),"Attempted collection descriptor");
 if(!b.at("process").is_null())need(!b.at("window").is_null()&&!b.at("loss").is_null()&&!b.at("processes").empty(),"Process collection window");
 if(!b.at("window").is_null()&&b.at("window").at("ready")==true)need(!b.at("process").is_null(),"READY without verified process");
 if(!b.at("window").is_null()&&b.at("window").at("integrity")=="complete")need(observationComplete(b),"False complete window integrity");
 if(b.at("status")=="complete")need(observationComplete(b),"False complete behavioral source");
 if(b.at("status")=="partial")need(!observationComplete(b),"False partial behavioral source");
}
void validateProcessModelAndRecs(const Json& r,const std::map<std::string,const Json*>& facts){
 const auto& pm=r.at("processModel");
 closed(pm,{"type","observedProcessCount","hasChildProcesses","architectures","evidenceIds"});
 need(choice(pm.at("type"),{"unknown","single_process_observed","multi_process_observed"}),"ProcessModel type");
 number(pm.at("observedProcessCount"),10000);need(pm.at("hasChildProcesses").is_boolean(),"ProcessModel hasChildProcesses");
 need(pm.at("architectures").is_array()&&pm.at("evidenceIds").is_array(),"ProcessModel arrays");
 for(const auto& id:pm.at("evidenceIds"))need(id.is_string()&&facts.contains(id.get<std::string>()),"ProcessModel evidence ref");
 need(pm==v10::synthesizeProcessModel(r),"ProcessModel deterministic consistency");

 const auto& recs=r.at("recommendedAdapters");need(recs.is_array(),"Recommendations array");
 for(const auto& rec:recs){
  closed(rec,{"adapterId","category","priority","applicability","targetArchitectures","observedCallers","rationale","supportingEvidenceIds","caveats"});
  textBound(rec.at("adapterId"),64);textBound(rec.at("category"),64);number(rec.at("priority"),10);
  need(choice(rec.at("applicability"),{"confirmed_by_behavior","suggested_by_static_and_runtime","suggested_by_static_only"}),"Recommendation applicability");
  need(rec.at("targetArchitectures").is_array()&&rec.at("observedCallers").is_array()&&rec.at("caveats").is_array(),"Recommendation arrays");
  textBound(rec.at("rationale"),512);
  need(rec.at("supportingEvidenceIds").is_array()&&!rec.at("supportingEvidenceIds").empty(),"Recommendation requires verified evidence");
  for(const auto& id:rec.at("supportingEvidenceIds"))need(id.is_string()&&facts.contains(id.get<std::string>()),"Recommendation evidence ref");
 }
 need(recs==v10::synthesizeRecommendations(r,pm,v10::RulesetTier::V11_R2),"Recommendations deterministic consistency");
}
}
Json emptyObservation(const char* status){
 Json names=Json::array();for(const auto* name:coreApis)names.push_back(name);
 Json enames=Json::array();for(const auto* name:extendedApis)enames.push_back(name);
 Json rnames=Json::array();for(const auto* name:regApis)rnames.push_back(name);
 return {{"status",status},{"session",nullptr},{"backend",nullptr},{"profile",{{"id",profileId},{"apis",names},{"extendedApis",enames},{"registryApis",rnames}}},{"attachedCoreApis",Json::array()},{"extendedApis",{{"requested",false},{"attachedApis",Json::array()}}},{"tzEnvPresent",false},{"process",nullptr},{"processes",Json::array()},{"moduleLoads",Json::array()},{"childPropagation",{{"requested",false},{"maxProcesses",maxProcesses},{"attempted",0},{"succeeded",0},{"skipped",0},{"skipReasons",{{"cig",0},{"crossArch",0},{"tableFull",0},{"other",0}}}}},{"window",nullptr},{"events",Json::array()},{"loss",nullptr},{"findings",Json::array()},{"registryEvents",Json::array()},{"registryLoss",nullptr},{"registryFindings",{{"requested",false},{"status","not_requested"},{"observedKeys",Json::array()},{"evidenceIds",Json::array()}}},{"cleanup",{{"status","not_run"},{"targetExited",false},{"resourcesReleased",false},{"jobObjectBound",false}}}};
}
Json unresolvedCaller(const char* reason){return rev10::unresolvedCaller(reason);}
std::string evidenceId(const Json& f){return rev10::evidenceId(f);}
Json backendDescriptor(std::string buildId,std::string dllSha,std::string architecture){return rev10::backendDescriptor(std::move(buildId),std::move(dllSha),std::move(architecture));}
Json processEvidence(const Json& b,const Json& p){return rev10::processEvidence(b,p);}
Json processEvidence(const Json& b){return rev10::processEvidence(b);}
Json moduleLoadEvidence(const Json& b,const Json& ml){return rev10::moduleLoadEvidence(b,ml);}
Json apiEvidence(const Json& b,const Json& e){return rev10::apiEvidence(b,e);}
Json registryEvidence(const Json& b,const Json& e){return rev10::registryEvidence(b,e);}
int exitCode(const ExitFacts& f,bool gap){return rev6::exitCode(f,gap);}
void projectReport(Result& out,const Request& q,Json b,bool eligible,const ExitFacts& supplied){
 requestCheck(q);ExitFacts f=supplied;switch(out.exitCode){case 2:f.argument=true;break;case 3:case 4:f.input=out.exitCode;break;case 5:f.internal=true;break;case 6:f.output=true;break;case 7:if(q.entry==Request::Entry::trace)f.input=7;else f.observe=true;break;default:break;}
 auto& r=out.report;r.erase("trace");r.erase("traceFindings");r["analysis"]["stageStatus"].erase("trace");
 r["diagnostics"].erase(std::remove_if(r["diagnostics"].begin(),r["diagnostics"].end(),[](const Json& d){return d.value("code","")=="NATIVE_TRACE_DISABLED_FOR_RELEASE";}),r["diagnostics"].end());
 for(auto s:{"NATIVE_TRACE_UNAVAILABLE","NO_NATIVE_RECORDING","TIMEZONE_USAGE_NOT_VERIFIED"})r["limitations"].erase(std::remove(r["limitations"].begin(),r["limitations"].end(),Json(s)),r["limitations"].end());
 capability::projectReport(out,{q.entry==Request::Entry::analyze?capability::Request::Mode::analyze:capability::Request::Mode::observe,staticRequested(q),q.input==Request::Input::baseline});
 need(std::none_of(r.at("evidence").begin(),r.at("evidence").end(),[](const Json& e){return e.value("source","")=="trace";}),"Projection requires basic facts only");
 const bool asked=behaviorRequested(q);if(q.entry==Request::Entry::trace)b=emptyObservation("unavailable");if(!asked)need(b==emptyObservation(),"Unrequested behavioral facts");
 if(q.entry==Request::Entry::run&&b.at("status")=="not_run")b=emptyObservation("unavailable");
 std::set<std::string> emittedProcIds;
 if(!b.at("process").is_null()){
  if(b.at("processes").empty()){
   Json rootEntry=b.at("process");rootEntry["parentPid"]=0;rootEntry["role"]="root";rootEntry["ready"]=b.at("window").value("ready",false);
   b["processes"].push_back(rootEntry);
  }
  for(const auto& pr:b.at("processes")){
   auto pe=processEvidence(b,pr);need(pr.at("processEvidenceId")==pe.at("id"),"Process Evidence ID");
   if(emittedProcIds.insert(pe.at("id").get<std::string>()).second)r["evidence"].push_back(pe);
  }
 }
 std::set<std::string> emittedModIds;
 for(const auto& ml:b.at("moduleLoads")){
  auto me=moduleLoadEvidence(b,ml);need(ml.at("evidenceId")==me.at("id"),"ModuleLoad Evidence ID");
  if(emittedModIds.insert(me.at("id").get<std::string>()).second)r["evidence"].push_back(me);
 }
 for(auto& e:b["events"]){auto ev=apiEvidence(b,e);need(e.at("evidenceId")==ev.at("id"),"API Evidence ID");r["evidence"].push_back(ev);}
 for(auto& e:b["registryEvents"]){auto ev=registryEvidence(b,e);need(e.at("evidenceId")==ev.at("id"),"Registry Evidence ID");r["evidence"].push_back(ev);}
 if(b.at("status")!="not_run"&&b.at("status")!="unavailable"){b["findings"]=findings(b);b["registryFindings"]=regFindings(b);}
 if(asked&&std::find(r["limitations"].begin(),r["limitations"].end(),Json("KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE"))==r["limitations"].end()){
  r["limitations"].push_back("KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE");
 }
 r["behavioralObservation"]=b;r["request"]={{"entry",entryName(q.entry)},{"input",inputName(q.input)},{"pidSelected",q.pidSelected}};
 r["schemaRevision"]=11;r["analyzerVersion"]="1.1.1";r["rulesetVersion"]=v10::adapterRulesetVersionV11_1;
 r["capabilities"]["apiTrace"]=true;r["capabilities"]["registryTrace"]=true;
 const auto count=static_cast<std::uint64_t>(b.at("events").size()+emittedProcIds.size()+emittedModIds.size());
 r["capabilityResults"][8]=behaviorRow(b,asked,eligible,q.entry,count);
 r["capabilityResults"][9]=registryRow(b,eligible,q.entry);
 if(q.entry==Request::Entry::run)r["analysis"]["mode"]="controlled_runtime_behavioral";else if(q.entry==Request::Entry::trace)r["analysis"]["mode"]=staticRequested(q)?"static_runtime_behavioral":"runtime_behavioral";
 if(asked)r["analysis"]["stageStatus"]["behavioralObservation"]=b.at("status");
 bool gap=asked&&b.at("status")!="complete";out.exitCode=rev11::exitCode(f,gap);r["analysis"]["exitCode"]=out.exitCode;r["analysis"]["exitFacts"]=exitValue(f);
 bool complete=out.exitCode==0;for(const auto& c:r.at("capabilityResults"))if(c.at("requested")==true&&c.at("status")!="COMPLETE")complete=false;
 r["analysis"]["status"]=!capability::reliableBasis(r)?"failed":complete?"complete":"partial";
 r["processModel"]=v10::synthesizeProcessModel(r);
 r["recommendedAdapters"]=v10::synthesizeRecommendations(r,r["processModel"],v10::RulesetTier::V11_R2);
 validateReport(r);
}
std::uint64_t behavioralAdditionsBytes(const Json& r){return rev8::behavioralAdditionsBytes(r);}
void validateReport(const Json& r){
 need(r.is_object()&&r.at("schemaVersion")==1&&r.at("schemaRevision")==11&&r.at("analyzerVersion")=="1.1.1"&&r.at("rulesetVersion")==v10::adapterRulesetVersionV11_1,"Revision11 dispatch");
 const auto q=requestFrom(r);const auto& b=r.at("behavioralObservation");observationShape(b);
 auto shape=envelope(L"");need(r.size()==shape.size()+3,"Closed revision11 report");for(const auto& [k,v]:shape.items()){(void)v;need(r.contains(k),"Missing common fields");}
 need(r.at("capabilities")==Json{{"staticAnalysis",true},{"runtimeAnalysis",true},{"apiTrace",true},{"registryTrace",true}},"Revision11 support metadata");
 auto basic=basicView(r,q);const auto& rows=r.at("capabilityResults");need(rows.is_array()&&rows.size()==10,"Fixed ten capabilities");
 for(std::size_t i=0;i<8;++i)need(rows.at(i)==basic.report.at("capabilityResults").at(i),"Basic capability relation");
 const bool asked=behaviorRequested(q);need(!asked?b.at("status")=="not_run":b.at("status")!="not_run","Behavior requested state");if(q.entry==Request::Entry::trace)need(b==emptyObservation("unavailable"),"Legacy trace must not instrument");
 if(asked)need(std::find(r.at("limitations").begin(),r.at("limitations").end(),Json("KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE"))!=r.at("limitations").end(),"Missing KUSER_SHARED_DATA limitation");
 auto availability=rows.at(8).at("availability");need(choice(availability,{"AVAILABLE","UNAVAILABLE"}),"Backend eligibility");
 const auto count=static_cast<std::uint64_t>(b.at("events").size()+b.at("processes").size()+b.at("moduleLoads").size());
 need(rows.at(8)==behaviorRow(b,asked,availability=="AVAILABLE",q.entry,count),"Behavior capability relation");
 auto regAvail=rows.at(9).at("availability");need(choice(regAvail,{"AVAILABLE","UNAVAILABLE"}),"Registry eligibility");
 need(rows.at(9)==registryRow(b,regAvail=="AVAILABLE",q.entry),"Registry capability relation");
 const auto mode=q.entry==Request::Entry::run?"controlled_runtime_behavioral":q.entry==Request::Entry::trace?(staticRequested(q)?"static_runtime_behavioral":"runtime_behavioral"):basic.report.at("analysis").at("mode").get<std::string>();need(r.at("analysis").at("mode")==mode,"Entry mode");
 const auto f=readExit(r.at("analysis").at("exitFacts"));const int code=rev11::exitCode(f,asked&&b.at("status")!="complete");need(r.at("analysis").at("exitCode")==code,"Exit precedence");
 bool complete=code==0;for(const auto& c:rows)if(c.at("requested")==true&&c.at("status")!="COMPLETE")complete=false;need(r.at("analysis").at("status")==(!capability::reliableBasis(r)?"failed":complete?"complete":"partial"),"Top-level reliable basis/status");
 if(asked)need(r.at("analysis").at("stageStatus").at("behavioralObservation")==b.at("status"),"Behavior stage");else need(!r.at("analysis").at("stageStatus").contains("behavioralObservation"),"Unrequested behavior stage");
 std::map<std::string,const Json*> facts;for(const auto& e:r.at("evidence")){need(e.is_object()&&e.contains("id")&&e.at("id").is_string(),"Evidence identity");need(facts.emplace(e.at("id").get<std::string>(),&e).second,"Duplicate Evidence");if(e.value("source","")=="trace"){auto copy=e;copy.erase("id");need(hash(e.at("id"),"t:")&&e.at("id")==evidenceId(copy),"Trace Evidence canonical hash");}}
 std::set<std::string> owned,eventIds,regEventIds;
 std::map<std::string,const Json*> procMap;
 if(!b.at("process").is_null()){
  const auto& p=b.at("process");auto pe=processEvidence(b,p);auto id=p.at("processEvidenceId").get<std::string>();
  need(facts.contains(id)&&*facts.at(id)==pe,"Launch Evidence reference");
  need(p.at("imagePath")==r.at("application").at("path")&&p.at("applicationSha256")==r.at("application").at("sha256"),"Image path/hash relationship");
  for(const auto& pr:b.at("processes")){
   auto pEv=processEvidence(b,pr);auto pidStr=pr.at("processEvidenceId").get<std::string>();
   need(facts.contains(pidStr)&&*facts.at(pidStr)==pEv,"Tracked process Evidence reference");
   owned.insert(pidStr);
   need(procMap.emplace(pr.at("processId").get<std::string>(),&pr).second,"Duplicate tracked processId");
  }
  need(procMap.contains(p.at("processId").get<std::string>()),"Root process missing from processes[]");
  const auto& rt=r.at("runtimeObservation");if(q.entry==Request::Entry::run&&!rt.at("selection").is_null()&&!rt.at("selection").at("pid").is_null())need(rt.at("selection").at("pid")==p.at("pid"),"Run snapshot root selection");
  for(const auto& snapshot:rt.at("processes"))if(snapshot.at("pid")==p.at("pid"))need(snapshot.at("id")==p.at("processId")&&snapshot.at("creationTimeTicks")==p.at("creationTimeTicks")&&snapshot.at("path")==p.at("imagePath"),"Run snapshot identity relationship");
 }
 for(const auto& ml:b.at("moduleLoads")){
  closed(ml,{"processId","pid","creationTimeTicks","name","path","baseAddress","size","qpcTicks","processEvidenceId","evidenceId"});
  const auto pidKey=ml.at("processId").get<std::string>();need(procMap.contains(pidKey),"ModuleLoad unknown processId");
  const auto& p=*procMap.at(pidKey);for(auto k:{"processId","pid","creationTimeTicks","processEvidenceId"})need(ml.at(k)==p.at(k),"ModuleLoad process tuple");
  textBound(ml.at("name"),260);textBound(ml.at("path"),4096);textBound(ml.at("baseAddress"),32);
  need(number(ml.at("size"))>0,"ModuleLoad size");ticks(ml.at("qpcTicks"));
  auto me=moduleLoadEvidence(b,ml);auto id=ml.at("evidenceId").get<std::string>();
  need(facts.contains(id)&&*facts.at(id)==me&&owned.insert(id).second,"ModuleLoad Evidence reference");
 }
 auto checkCaller=[&](const Json& cm,const std::string& processId){
  callerShape(cm);
  if(cm.at("status")=="resolved"){
   const auto mid=cm.at("moduleEvidenceId").get<std::string>();
   need(facts.contains(mid),"Caller module Evidence reference");
   const auto& mf=*facts.at(mid);
   const bool isRt=mf.value("source","")=="runtime"&&mf.value("kind","")=="module_presence";
   const bool isLdr=mf.value("source","")=="trace"&&mf.value("kind","")=="module_load_observed";
   need((isRt||isLdr)&&mf.at("subject").at("processId")==processId&&mf.at("value").at("name")==cm.at("name")&&mf.at("value").at("path")==cm.at("path"),"Caller module Evidence consistency");
  }
 };
 std::set<std::string> attachedCore;
 for(const auto& a:b.at("attachedCoreApis"))attachedCore.insert(a.get<std::string>());
 std::uint64_t previous=0;
 for(const auto& e:b.at("events")){closed(e,{"eventId","sessionId","windowId","backendDescriptorId","processId","pid","creationTimeTicks","architecture","tid","sequence","qpcTicks","receivedAt","apiId","api","timezoneArgument","timezoneContext","callerModule","processEvidenceId","evidenceId"});
  need(!b.at("process").is_null()&&!b.at("window").at("openedQpc").is_null()&&b.at("window").at("ready")==true,"Event before ready/open");
  const auto pidKey=e.at("processId").get<std::string>();need(procMap.contains(pidKey),"Event unknown processId");
  const auto& p=*procMap.at(pidKey);for(auto k:{"processId","pid","creationTimeTicks","architecture","processEvidenceId"})need(e.at(k)==p.at(k),"Event process tuple");
  need(e.at("sessionId")==b.at("session")&&e.at("windowId")==b.at("window").at("id")&&e.at("backendDescriptorId")==b.at("backend").at("id"),"Event provenance");
  auto seq=number(e.at("sequence"));need(seq>previous,"Replay/reordered event");if(b.at("status")=="complete")need(seq==previous+1,"Unexplained complete-window sequence gap");previous=seq;need(e.at("eventId")==b.at("session").get<std::string>()+":event:"+std::to_string(seq)&&eventIds.insert(e.at("eventId").get<std::string>()).second,"Event identity");
  auto aid=number(e.at("apiId"),allApis.size()-1);need(e.at("api")==allApis[aid],"API profile binding");
  if(aid<coreApis.size())need(attachedCore.count(coreApis[aid])>0,"Core API event without attached hook");
  if(aid>=coreApis.size())need(b.at("extendedApis").at("requested")==true,"Extended API event without request");
  if(!apiHasTimezoneArgument(aid))need(e.at("timezoneArgument")=="not_applicable"&&e.at("timezoneContext")=="system_default_requested","Query argument context");
  else need(choice(e.at("timezoneArgument"),{"null","non_null"})&&e.at("timezoneContext")==(e.at("timezoneArgument")=="null"?"system_default_requested":"explicit_argument"),"Nullness-only context");
  checkCaller(e.at("callerModule"),pidKey);
  need(number(e.at("tid"),MAXDWORD)>0,"Thread identity");auto qpc=ticks(e.at("qpcTicks"));need(qpc>=ticks(b.at("window").at("openedQpc")),"Event window start");if(!b.at("window").at("closedQpc").is_null())need(qpc<=ticks(b.at("window").at("closedQpc")),"Event window end");textBound(e.at("receivedAt"),64);
  auto ev=apiEvidence(b,e);auto id=e.at("evidenceId").get<std::string>();need(facts.contains(id)&&*facts.at(id)==ev&&owned.insert(id).second,"API Evidence reference");
 }
 std::uint64_t regPrev=0;
 for(const auto& e:b.at("registryEvents")){closed(e,{"eventId","sessionId","windowId","backendDescriptorId","processId","pid","creationTimeTicks","architecture","tid","sequence","qpcTicks","receivedAt","regApiId","regApi","keyCategory","keyPath","valueName","callerModule","processEvidenceId","evidenceId"});
  need(!b.at("process").is_null()&&!b.at("window").at("openedQpc").is_null()&&b.at("window").at("ready")==true,"RegEvent before ready/open");
  const auto pidKey=e.at("processId").get<std::string>();need(procMap.contains(pidKey),"RegEvent unknown processId");
  const auto& p=*procMap.at(pidKey);for(auto k:{"processId","pid","creationTimeTicks","architecture","processEvidenceId"})need(e.at(k)==p.at(k),"RegEvent process tuple");
  need(e.at("sessionId")==b.at("session")&&e.at("windowId")==b.at("window").at("id")&&e.at("backendDescriptorId")==b.at("backend").at("id"),"RegEvent provenance");
  auto seq=number(e.at("sequence"));need(seq>regPrev,"Replay/reordered reg event");if(b.at("status")=="complete")need(seq==regPrev+1,"Unexplained complete-window reg sequence gap");regPrev=seq;
  need(e.at("eventId")==b.at("session").get<std::string>()+":reg:"+std::to_string(seq)&&regEventIds.insert(e.at("eventId").get<std::string>()).second,"RegEvent identity");
  auto rid=number(e.at("regApiId"),regApis.size()-1);need(e.at("regApi")==regApis[rid],"Reg API binding");
  need(choice(e.at("keyCategory"),{"time_zone_information","time_zones"}),"Whitelisted reg category");
  textBound(e.at("keyPath"),256);
  const auto kp=e.at("keyPath").get<std::string>();
  need(kp.rfind("HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",0)==0||kp.rfind("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones",0)==0,"Strict timezone registry whitelist");
  if(!e.at("valueName").is_null())textBound(e.at("valueName"),64);
  checkCaller(e.at("callerModule"),pidKey);
  need(number(e.at("tid"),MAXDWORD)>0,"Reg thread identity");auto qpc=ticks(e.at("qpcTicks"));need(qpc>=ticks(b.at("window").at("openedQpc")),"RegEvent window start");if(!b.at("window").at("closedQpc").is_null())need(qpc<=ticks(b.at("window").at("closedQpc")),"RegEvent window end");textBound(e.at("receivedAt"),64);
  auto ev=registryEvidence(b,e);auto id=e.at("evidenceId").get<std::string>();need(facts.contains(id)&&*facts.at(id)==ev&&owned.insert(id).second,"Reg Evidence reference");
 }
 for(const auto& [id,e]:facts)if(e->at("source")=="trace")need(owned.contains(id),"Orphan trace Evidence");
 if(b.at("status")!="not_run"&&b.at("status")!="unavailable"){need(b.at("findings")==findings(b),"Findings/negative integrity");need(b.at("registryFindings")==regFindings(b),"Registry findings integrity");}
 validateProcessModelAndRecs(r,facts);
 need(behavioralAdditionsBytes(r)<=additionBytes,"Behavioral additions bound");
 auto terminalFindings=b.at("findings");for(auto& finding:terminalFindings)finding.erase("evidenceIds");
 auto terminal=trace::reportprojection::encodedBytes(Json{{"loss",b.at("loss")},{"registryLoss",b.at("registryLoss")},{"window",b.at("window")},{"cleanup",b.at("cleanup")},{"findings",terminalFindings},{"status",b.at("status")},{"capabilityResults",Json::array({rows.at(8),rows.at(9)})}});
 need(terminal<=terminalReserve&&behavioralAdditionsBytes(r)-terminal<=additionBytes-terminalReserve,"Normal/terminal bound");
}
void validateAnyReport(const Json& r,const Json* prior){auto rev=r.value("schemaRevision",0);if(rev==11)validateReport(r);else rev10::validateAnyReport(r,prior);}
std::string serializeReport(const Json& r){validateReport(r);return trace::serializeTraceReport(r);}
}
