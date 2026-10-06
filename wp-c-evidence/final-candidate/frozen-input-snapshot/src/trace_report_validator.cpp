#include "trace_report.h"
#include "trace_report_projection.h"
#include "trace_raw_bytes.h"
#include <algorithm>
#include <map>
#include <regex>
#include <set>

namespace analyzer::trace {
namespace {
void check(bool b,const char* why){if(!b)throw std::invalid_argument(why);}
bool integer(const Json& x,std::uint64_t max=UINT64_MAX){return x.is_number_integer() && (!x.is_number_integer() || x.is_number_unsigned() || x.get<std::int64_t>()>=0) && x.get<std::uint64_t>()<=max;}
bool text(const Json& x,std::size_t max=8192,bool empty=false){if(!x.is_string())return false;const auto& s=x.get_ref<const std::string&>();if((!empty && s.empty()) || s.size()>max || s.find('\0')!=std::string::npos)return false;try{return utf8(wide(s))==s;}catch(const std::exception&){return false;}}
bool nullableText(const Json& x){return x.is_null() || text(x);}
bool utc(const Json& x){return x.is_string() && reportUtc(x.get_ref<const std::string&>());}
bool hex(const Json& x,std::string prefix,std::size_t n){return x.is_string() && x.get_ref<const std::string&>().size()==prefix.size()+n && x.get_ref<const std::string&>().starts_with(prefix) && x.get_ref<const std::string&>().substr(prefix.size()).find_first_not_of("0123456789abcdef")==std::string::npos;}
bool oneOf(const Json& x,std::initializer_list<const char*> values){return std::any_of(values.begin(),values.end(),[&](const char* v){return x==v;});}
bool sortedStrings(const Json& x){if(!x.is_array())return false;std::string previous;for(const auto& v:x){if(!text(v) || (!previous.empty() && previous>=v.get_ref<const std::string&>()))return false;previous=v.get<std::string>();}return true;}
void strings(const Json& values){check(values.is_array(),"Expected string array");std::set<std::string> unique;for(const auto& v:values)check(text(v) && unique.insert(v.get<std::string>()).second,"Invalid/duplicate string value");}
std::string aggregateKey(const Json& e){return Json::array({e.at("sessionId"),e.at("processId"),e.at("tid"),e.at("bindingId"),e.at("api"),e.at("apiCandidates"),e.at("callerAddress"),e.at("callerModulePath"),e.at("callerGeneration"),e.at("callerStatus"),e.at("timezoneContext")}).dump();}
std::string canonicalBinding(const Json& b,const Json& session){return "tb:"+sha256(Json::array({session,b.at("processId"),b.at("api"),b.at("apiCandidates"),b.at("implementationModulePath"),b.at("address"),b.at("generation")}).dump());}
void identity(const Json& t){check(integer(t.at("pid"),UINT32_MAX) && t.at("pid")!=0 && reportU64(t.at("creationTimeTicks"),false),"Invalid target PID/ticks");
    check(t.at("processId")=="p:"+std::to_string(t.at("pid").get<std::uint32_t>())+":"+t.at("creationTimeTicks").get<std::string>(),"Invalid target identity ID");check(text(t.at("processPath")) && oneOf(t.at("runtimeArchitecture"),{"x64","x86"}),"Invalid attempted target path/architecture");check(hex(t.at("processEvidenceId"),"r:",64),"Invalid target process evidence reference");}
}
void validateTraceReport(const Json& report,const Json* prior,const TraceReportContext* actual,const std::vector<TargetIdentity>* expectedC){
    reportObject(report,{"schemaVersion","schemaRevision","analyzerVersion","rulesetVersion","application","capabilities","analysis","framework","processModel","timezoneSources","timezoneSourceEvidence","recommendedAdapters","evidence","staticAnalysis","diagnostics","limitations","runtimeObservation","staticBaseline","trace","traceFindings","limitationScopes"});
    check(report.at("schemaVersion")==1 && report.at("schemaRevision")==4 && report.at("analyzerVersion")=="0.3.0" && report.at("rulesetVersion")=="0.1-r2","Trace version dispatch");
    check(report.at("capabilities").at("apiTrace")==true && report.at("capabilities").at("registryTrace")==false,"Trace capability");
    check(oneOf(report.at("analysis").at("mode"),{"runtime_trace","static_runtime_trace"}),"Trace mode");
    check(report.at("recommendedAdapters")==Json::array(),"Adapter boundary");
    const auto& trace=report.at("trace");reportObject(trace,{"specVersion","profile","status","sessionId","startedAt","completedAt","backend","selection","limits","recordingStartedAt","recordingEndedAt","bindings","events","aggregates","loss","cleanup","diagnostics","limitations"});
    check(trace.at("specVersion")==specVersion && trace.at("profile")=="tz-core-1" && oneOf(trace.at("status"),{"complete","partial","failed"}),"Trace fixed scope/status");
    for(const auto* key:{"startedAt","completedAt","recordingStartedAt","recordingEndedAt"})check(trace.at(key).is_null() || utc(trace.at(key)),"Invalid trace UTC");
    const auto& session=trace.at("sessionId");const bool hasSession=!session.is_null();
    if(hasSession){check(session.is_string() && std::regex_match(session.get_ref<const std::string&>(),std::regex("trace:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")),"Invalid session ID");check(utc(trace.at("startedAt")) && utc(trace.at("completedAt")),"Session missing actual epochs");}
    else check(trace.at("startedAt").is_null() && trace.at("completedAt").is_null() && trace.at("status")=="failed","No-session failure cannot invent session epochs/success");
    const auto& limits=trace.at("limits");reportObject(limits,{"durationMs","maxEvents","maxRawBytes","maxTraceBytes","maxProcesses","prepareTimeoutMs","cleanupTimeoutMs"});
    check(integer(limits.at("durationMs"),30000) && limits.at("durationMs")!=0 && integer(limits.at("maxEvents"),20000) && limits.at("maxEvents")!=0,"Trace duration/event hard limits");
    check(limits.at("maxRawBytes")==16*1024*1024 && limits.at("maxTraceBytes")==48*1024*1024 && limits.at("maxProcesses")==16 && limits.at("prepareTimeoutMs")==10000 && limits.at("cleanupTimeoutMs")==3000,"Frozen runtime caps");
    const auto& cleanup=trace.at("cleanup");reportObject(cleanup,{"status","processIds","diagnosticCodes"});check(oneOf(cleanup.at("status"),{"not_run","complete","unconfirmed"}),"Cleanup shape");strings(cleanup.at("processIds"));strings(cleanup.at("diagnosticCodes"));strings(trace.at("limitations"));
    const auto& backend=trace.at("backend");
    if(!backend.is_null()){reportObject(backend,{"id","name","version","buildId","policyId","hostArchitecture","targetArchitectures","agentBuildHash"});auto unhashed=backend;unhashed.erase("id");
        check(backend.at("id")=="backend:"+sha256(unhashed.dump()) && text(backend.at("name")) && text(backend.at("version")) && hex(backend.at("buildId"),"",64),"Backend descriptor/hash");
        check(backend.at("policyId")=="analyzer-observe-only-1" && backend.at("hostArchitecture")=="x64" && hex(backend.at("agentBuildHash"),"",64),"Backend policy/arch/provenance");check(backend.at("targetArchitectures").is_array(),"Backend target architectures");for(const auto& a:backend.at("targetArchitectures"))check(oneOf(a,{"x86","x64"}),"Unsupported descriptor architecture");}
    check(!hasSession || !backend.is_null(),"Session without descriptor");
    std::map<std::string,const Json*> evidence,targets,bindings,events,aggregates;std::set<std::string> partition;
    check(report.at("evidence").is_array(),"Evidence array");
    for(const auto& e:report.at("evidence")){check(e.is_object() && text(e.at("id")) && evidence.emplace(e.at("id").get<std::string>(),&e).second,"Duplicate evidence ID");
        if(e.at("source")=="static"){check(hex(e.at("id"),"s:",64),"Static evidence ID");check(e.at("id")=="s:"+sha256(Json::array({report.at("application").at("sha256"),e.at("method"),e.at("artifact"),e.at("locator"),e.at("value")}).dump()),"Static evidence changed");}
        else if(e.at("source")=="runtime"){auto fact=e;fact.erase("id");check(e.at("id")==runtimeEvidenceId(fact),"Runtime evidence hash");}
        else check(e.at("source")=="trace" && hex(e.at("id"),"t:",64),"Evidence source union");}
    const auto& selection=trace.at("selection");reportObject(selection,{"rootProcessId","scope","frozenAt","targets","excluded","childPropagation"});
    check(oneOf(selection.at("scope"),{"root","existing-tree"}) && selection.at("childPropagation")=="disabled","Frozen scope");check(selection.at("frozenAt").is_null() || utc(selection.at("frozenAt")),"Freeze UTC");
    check(selection.at("targets").is_array() && selection.at("targets").size()<=16 && selection.at("excluded").is_array() && selection.at("targets").size()+selection.at("excluded").size()<=128,"Target/candidate caps");
    for(const auto& t:selection.at("targets")){reportObject(t,{"processId","pid","creationTimeTicks","processPath","runtimeArchitecture","processEvidenceId","status","reasonCodes"});identity(t);const auto id=t.at("processId").get<std::string>();
        check(targets.emplace(id,&t).second && partition.insert(id).second && oneOf(t.at("status"),{"recorded","partial","failed"}) && t.at("reasonCodes").is_array(),"Invalid target terminal/uniqueness");
        strings(t.at("reasonCodes"));
        check(evidence.contains(t.at("processEvidenceId").get<std::string>()),"Missing process evidence");const auto& r=*evidence.at(t.at("processEvidenceId").get<std::string>());
        check(r.at("source")=="runtime" && r.at("kind")=="process_presence" && r.at("subject").at("processId")==t.at("processId") && r.at("value").at("pid")==t.at("pid") && r.at("value").at("creationTimeTicks")==t.at("creationTimeTicks") && r.at("value").at("path")==t.at("processPath") && r.at("value").at("runtimeArchitecture")==t.at("runtimeArchitecture"),"Observer process linkage mismatch");}
    for(const auto& e:selection.at("excluded")){reportObject(e,{"processId","pid","reasonCode"});check(text(e.at("processId")) && integer(e.at("pid"),UINT32_MAX) && e.at("pid")!=0 && text(e.at("reasonCode")),"Excluded shape");check(partition.insert(e.at("processId").get<std::string>()).second,"Targets/excluded overlap/duplicate");}
    if(expectedC){std::set<std::string> expected;for(const auto& t:*expectedC){check(expected.insert(t.processId).second,"Duplicate expected C");}check(expected==partition,"Independent expected C mismatch");
        const auto queue=expectedC->empty()?std::vector<TargetIdentity>{}:frozenAttemptQueue(expectedC->front().processId,*expectedC);
        std::set<std::string> prefix;for(const auto& t:queue)prefix.insert(t.processId);
        for(const auto& [id,t]:targets)check(prefix.contains(id),"Target outside frozen prefix/refill");
        for(const auto& e:selection.at("excluded"))check(prefix.contains(e.at("processId"))?e.at("reasonCode")!="PROCESS_BUDGET":e.at("reasonCode")=="PROCESS_BUDGET","Wrong process-budget reason");
        if(!expectedC->empty())check(selection.at("rootProcessId")==expectedC->front().processId,"Wrong root identity");}
    check(trace.at("bindings").is_array() && trace.at("events").is_array() && trace.at("aggregates").is_array(),"Trace fact arrays");std::map<std::string,unsigned> bindingCounts;
    for(const auto& b:trace.at("bindings")){reportObject(b,{"bindingId","processId","processEvidenceId","api","apiCandidates","apiModule","exportModule","exportModulePath","implementationModule","implementationModulePath","address","generation","resolution","forwarderChain","status","reasonCodes","windows"});
        check(hasSession && targets.contains(b.at("processId").get<std::string>()) && ++bindingCounts[b.at("processId").get<std::string>()]<=64,"Binding outside target/history cap");check(b.at("processEvidenceId")==targets.at(b.at("processId").get<std::string>())->at("processEvidenceId"),"Binding process evidence");
        check(sortedStrings(b.at("apiCandidates")) && (b.at("api").is_null()?b.at("apiCandidates").size()>=2:b.at("apiCandidates")==Json::array({b.at("api")})),"Binding alias semantics");
        check(integer(b.at("generation")) && oneOf(b.at("resolution"),{"export_address","forwarder_resolved","resolved_address_chain_unknown","unresolved"}),"Binding generation/resolution");
        for(const auto* key:{"apiModule","exportModule","exportModulePath","implementationModule","implementationModulePath"})check(nullableText(b.at(key)),"Binding module/path");
        check(b.at("address").is_null() || hex(b.at("address"),"0x",16),"Binding address");check(b.at("resolution")=="unresolved" || !b.at("address").is_null(),"Resolved binding missing address");
        check(b.at("bindingId")==canonicalBinding(b,session) && bindings.emplace(b.at("bindingId").get<std::string>(),&b).second,"Binding ID/hash/uniqueness");
        check(b.at("forwarderChain").is_array() && b.at("forwarderChain").size()<=8 && b.at("reasonCodes").is_array() && b.at("windows").is_array(),"Binding bounded detail arrays");
        strings(b.at("reasonCodes"));
        for(const auto& f:b.at("forwarderChain")){reportObject(f,{"module","symbol","forwarderTarget"});check(text(f.at("module")) && text(f.at("symbol")) && text(f.at("forwarderTarget")),"Forwarder detail");}
        check(oneOf(b.at("status"),{"active_window","partial","failed","unavailable"}),"Binding status");
        const BindingState* fact=nullptr;if(actual && actual->model){const auto it=actual->model->bindings().find(b.at("bindingId"));check(it!=actual->model->bindings().end(),"Binding not in actual model");fact=&it->second;check(b.at("windows").size()==fact->windows.size(),"Lost/added actual windows");}
        std::size_t wi=0;for(const auto& w:b.at("windows")){validateReportWindow(w,fact?&fact->windows.at(wi):nullptr);++wi;
            if(b.at("status")=="active_window")check(w.at("complete")==true && !w.at("activeUntil").is_null(),"Incomplete binding labeled complete coverage");}
        if(b.at("status")=="unavailable" || b.at("status")=="failed")check(b.at("windows").empty(),"Unavailable/failed binding invented coverage");
        if(b.at("status")=="active_window")check(!b.at("windows").empty(),"Active coverage without window");}
    std::map<std::string,std::string> lastSequence;
    for(const auto& e:trace.at("events")){reportObject(e,{"eventId","sessionId","observedAt","receivedAt","sequence","pid","tid","processId","creationTimeTicks","processPath","processEvidenceId","runtimeArchitecture","bindingId","api","apiCandidates","apiModule","implementationModule","implementationModulePath","callerAddress","callerModule","callerModulePath","callerRva","callerGeneration","callerStatus","callerReason","timezoneContext","eventKind","source","method","count","registry","reliability","provenance"});
        check(e.at("source")=="trace" && e.at("method")=="function_entry_interception" && e.at("eventKind")=="api_call_entry" && e.at("registry").is_null() && integer(e.at("count"),1) && e.at("count")==1,"Trace entry allowlist");
        const auto pid=e.at("processId").get<std::string>();check(targets.contains(pid) && bindings.contains(e.at("bindingId").get<std::string>()),"Event dangling/excluded references");
        const auto& t=*targets.at(pid);const auto& b=*bindings.at(e.at("bindingId").get<std::string>());
        check(e.at("sessionId")==session && reportU64(e.at("sequence"),false) && e.at("eventId")=="te:"+session.get<std::string>().substr(6)+":"+pid+":"+e.at("sequence").get<std::string>() && events.emplace(e.at("eventId"),&e).second,"Event ID/sequence/session");
        const auto seq=e.at("sequence").get<std::string>();const auto previous=lastSequence[pid];check(previous.empty() || previous.size()<seq.size() || (previous.size()==seq.size() && previous<seq),"Event order");lastSequence[pid]=seq;
        check(utc(e.at("observedAt")) && utc(e.at("receivedAt")) && integer(e.at("tid"),UINT32_MAX) && e.at("tid")!=0,"Event time/TID");
        for(const auto* key:{"pid","creationTimeTicks","processPath","processEvidenceId","runtimeArchitecture"})check(e.at(key)==t.at(key),"Event target identity");
        for(const auto* key:{"processId","processEvidenceId","api","apiCandidates","apiModule","implementationModule","implementationModulePath"})check(e.at(key)==b.at(key),"Event binding generation/alias identity");
        check(!b.at("windows").empty() && b.at("status")!="failed" && b.at("status")!="unavailable","Event without applicable window");
        check(oneOf(e.at("callerStatus"),{"matched","unknown","failed"}) && oneOf(e.at("timezoneContext"),{"system_default_requested","explicit_argument","not_applicable","unknown"}),"Event classifications");
        check(e.at("callerAddress").is_null() || hex(e.at("callerAddress"),"0x",16),"Caller address");
        if(e.at("callerStatus")=="matched")check(hex(e.at("callerAddress"),"0x",16) && text(e.at("callerModule")) && text(e.at("callerModulePath")) && hex(e.at("callerRva"),"0x",16) && integer(e.at("callerGeneration")) && e.at("callerReason").is_null(),"Matched caller completeness");
        else check(e.at("callerModule").is_null() && e.at("callerModulePath").is_null() && e.at("callerRva").is_null() && e.at("callerGeneration").is_null() && text(e.at("callerReason")),"Unknown/failed caller invented mapping");
        reportObject(e.at("reliability"),{"observation","identity","caller","count"});check(e.at("reliability")==Json({{"observation","direct_entry"},{"identity","verified"},{"caller",e.at("callerStatus")},{"count","exact_record"}}),"Entry reliability");
        reportObject(e.at("provenance"),{"backendDescriptorId","agentBuildHash","traceSpecVersion","processEvidenceId","bindingId"});check(e.at("provenance")==Json({{"backendDescriptorId",backend.at("id")},{"agentBuildHash",backend.at("agentBuildHash")},{"traceSpecVersion",specVersion},{"processEvidenceId",e.at("processEvidenceId")},{"bindingId",e.at("bindingId")}}),"Entry provenance");
        if(actual && actual->model){const auto found=std::find_if(actual->model->events().begin(),actual->model->events().end(),[&](const auto& x){return x.entry.eventId==e.at("eventId").get<std::string>();});check(found!=actual->model->events().end() && e==rawEventValue(*found),"Event changed/lost first receipt or added after terminal generation");}}
    check(events.size()<=limits.at("maxEvents").get<std::size_t>() && trace.at("events").dump().size()<=16*1024*1024,"Retained raw hard limits");
    std::set<std::string> grouped;std::set<std::string> traceEvidenceRefs;
    for(const auto& a:trace.at("aggregates")){reportObject(a,{"aggregateId","sessionId","processId","tid","bindingId","api","apiCandidates","callerAddress","callerModulePath","callerGeneration","callerStatus","timezoneContext","eventIds","count","countMeaning","firstObservedAt","lastObservedAt","coverageStatus","evidenceId"});
        check(a.at("eventIds").is_array() && !a.at("eventIds").empty() && integer(a.at("count"),20000) && a.at("count")==a.at("eventIds").size() && a.at("countMeaning")=="retained_entry_events","Aggregate count");
        const Json* first=nullptr;const Json* last=nullptr;for(const auto& id:a.at("eventIds")){check(text(id) && events.contains(id) && grouped.insert(id).second,"Aggregate raw reference duplicate/dangling");const auto* e=events.at(id);if(!first)first=e;
            if(last){const auto x=last->at("sequence").get<std::string>(),y=e->at("sequence").get<std::string>();check(x.size()<y.size() || (x.size()==y.size() && x<y),"Aggregate sequence order");}last=e;
            for(const auto* key:{"sessionId","processId","tid","bindingId","api","apiCandidates","callerAddress","callerModulePath","callerGeneration","callerStatus","timezoneContext"})check(a.at(key)==e->at(key),"Aggregate key/entry disagreement");}
        check(a.at("aggregateId")=="ta:"+sha256(aggregateKey(*first)) && aggregates.emplace(a.at("aggregateId"),&a).second,"Aggregate hash/duplicate");
        check(a.at("firstObservedAt")==first->at("observedAt") && a.at("lastObservedAt")==last->at("observedAt") && oneOf(a.at("coverageStatus"),{"complete","partial","unknown"}),"Aggregate observation order/coverage");
        check(evidence.contains(a.at("evidenceId")) && traceEvidenceRefs.insert(a.at("evidenceId")).second,"Missing/duplicate Trace Evidence");const auto& e=*evidence.at(a.at("evidenceId"));reportObject(e,{"id","source","kind","method","subject","observation","value","meaning","provenance"});auto unhashed=e;unhashed.erase("id");
        check(e.at("id")=="t:"+sha256(unhashed.dump()) && e.at("source")=="trace" && e.at("kind")=="api_entry_observed" && e.at("method")=="function_entry_interception" && e.at("meaning")=="api_entry_observed_in_window","Trace Evidence hash/source");
        check(e.at("subject")==Json({{"processId",a.at("processId")},{"pid",first->at("pid")},{"tid",a.at("tid")},{"bindingId",a.at("bindingId")}}) && e.at("observation")==Json({{"sessionId",session},{"firstObservedAt",a.at("firstObservedAt")},{"lastObservedAt",a.at("lastObservedAt")}}),"Trace Evidence subject/observation");
        check(e.at("value")==Json({{"aggregateId",a.at("aggregateId")},{"eventIds",a.at("eventIds")},{"count",a.at("count")},{"api",a.at("api")},{"apiCandidates",a.at("apiCandidates")},{"timezoneContext",a.at("timezoneContext")},{"callerStatus",a.at("callerStatus")}}) && e.at("provenance")==Json({{"backendDescriptorId",backend.at("id")},{"processEvidenceId",first->at("processEvidenceId")}}),"Trace Evidence value/provenance");}
    check(grouped.size()==events.size(),"Raw event absent from aggregate");for(const auto& [id,e]:evidence)if(e->at("source")=="trace")check(traceEvidenceRefs.contains(id),"Unbacked or negative Trace Evidence");
    for(const auto& [id,t]:targets){bool recorded=false,full=true;
        for(const auto& [bid,b]:bindings)if(b->at("processId")==id){recorded|=!b->at("windows").empty();if(b->at("status")=="partial" || b->at("status")=="failed")full=false;
            for(const auto& w:b->at("windows"))full &= w.at("complete")==true && !w.at("activeUntil").is_null();}
        if(t->at("status")=="failed")check(!recorded,"Recorded binding in failed target");
        else check(recorded,"Recorded/partial target without a recording window");
        if(t->at("status")=="recorded")check(full && cleanup.at("status")=="complete" && t->at("reasonCodes").empty(),"Incomplete window/cleanup promoted to recorded target");}
    const auto& loss=trace.at("loss");reportObject(loss,{"retainedEvents","droppedKnown","lossUnknown","internalSuppressed","stoppedByBudget","reasons"});check(integer(loss.at("retainedEvents"),20000) && loss.at("retainedEvents")==events.size() && (loss.at("droppedKnown").is_null() || integer(loss.at("droppedKnown"))) && integer(loss.at("internalSuppressed")) && loss.at("lossUnknown").is_boolean() && loss.at("stoppedByBudget").is_boolean() && loss.at("reasons").is_array(),"Loss summary truth/shape");
    strings(loss.at("reasons"));check(!loss.at("droppedKnown").is_null() || loss.at("lossUnknown")==true,"Unknown loss cannot imply zero");
    for(const auto& d:trace.at("diagnostics")){reportObject(d,{"code","severity","stage","message","nativeError","processId","bindingId"});check(text(d.at("code")) && oneOf(d.at("severity"),{"info","warning","error"}) && oneOf(d.at("stage"),{"prepare","attach","identity","hook","collect","transport","stop","export"}) && text(d.at("message"),2048,true) && (d.at("nativeError").is_null() || integer(d.at("nativeError"),UINT32_MAX)) && nullableText(d.at("processId")) && nullableText(d.at("bindingId")),"Trace diagnostic shape/privacy");}
    std::set<std::string> findingKeys;check(report.at("traceFindings").is_array(),"Findings array");
    for(const auto& f:report.at("traceFindings")){reportObject(f,{"processId","api","apiCandidates","status","coverageStatus","traceEvidenceIds","staticEvidenceIds","runtimeEvidenceIds","correlationKind","limitations"});check(targets.contains(f.at("processId")) && oneOf(f.at("status"),{"observed","not_observed_in_window","unavailable","partial","failed","unknown"}) && oneOf(f.at("coverageStatus"),{"complete","partial","unknown"}) && oneOf(f.at("correlationKind"),{"exact_symbol_and_binding_alias","name_only","none"}),"Finding status/source boundary");
        strings(f.at("limitations"));check(findingKeys.insert(Json::array({f.at("processId"),f.at("api"),f.at("apiCandidates")}).dump()).second,"Duplicate Finding group");
        check(sortedStrings(f.at("apiCandidates")) && (f.at("api").is_null()?f.at("apiCandidates").size()>=2:f.at("apiCandidates")==Json::array({f.at("api")})),"Finding alias ambiguity changed");
        for(const auto* field:{"traceEvidenceIds","staticEvidenceIds","runtimeEvidenceIds"}){check(f.at(field).is_array(),"Finding references");for(const auto& id:f.at(field)){check(evidence.contains(id),"Finding dangling evidence");const auto expected=std::string(field)=="traceEvidenceIds"?"trace":std::string(field)=="staticEvidenceIds"?"static":"runtime";check(evidence.at(id)->at("source")==expected,"Finding source mixing");}}
        std::set<std::string> expectedEvidence;bool applicable=false;for(const auto& [bid,b]:bindings)if(b->at("processId")==f.at("processId") && b->at("api")==f.at("api") && b->at("apiCandidates")==f.at("apiCandidates")){applicable=true;for(const auto& [aid,a]:aggregates)if(a->at("bindingId")==bid)expectedEvidence.insert(a->at("evidenceId").get<std::string>());}
        check(applicable,"Finding without applicable binding");strings(f.at("traceEvidenceIds"));std::set<std::string> actualEvidence;for(const auto& id:f.at("traceEvidenceIds"))actualEvidence.insert(id.get<std::string>());check(actualEvidence==expectedEvidence,"Finding lost/added trace group references");
        check((f.at("status")=="observed")==!actualEvidence.empty(),"Module/window existence substituted for an API call");
        if(f.at("status")=="not_observed_in_window"){check(cleanup.at("status")=="complete" && f.at("coverageStatus")=="complete" && f.at("traceEvidenceIds").empty() && !loss.at("lossUnknown").get<bool>() && loss.at("droppedKnown")==0 && targets.at(f.at("processId"))->at("status")=="recorded","Negative Finding on partial/loss/unconfirmed");
            bool found=false;for(const auto& [id,b]:bindings)if(b->at("processId")==f.at("processId") && b->at("api")==f.at("api") && b->at("apiCandidates")==f.at("apiCandidates")){for(const auto& w:b->at("windows")){found=true;check(w.at("complete")==true && !w.at("activeUntil").is_null(),"Negative Finding with unknown/incomplete window");}}check(found,"Negative Finding without applicable window");}}
    if(trace.at("status")=="complete"){check(cleanup.at("status")=="complete" && selection.at("excluded").empty() && !targets.empty() && !loss.at("lossUnknown").get<bool>() && loss.at("droppedKnown")==0 && trace.at("diagnostics").empty(),"False complete session");for(const auto& [id,t]:targets)check(t->at("status")=="recorded" && t->at("reasonCodes").empty(),"False recorded target");}
    check(report.at("analysis").at("stageStatus").at("trace")==trace.at("status"),"Stage trace disagreement");
    for(const auto& l:report.at("limitationScopes")){reportObject(l,{"code","scope"});check(text(l.at("code")) && oneOf(l.at("scope"),{"static","runtime","trace","report"}),"Limitation scope");}
    if(prior){for(const auto* field:{"application","framework","processModel","timezoneSources","timezoneSourceEvidence","staticAnalysis","staticBaseline","runtimeObservation","recommendedAdapters"})check(report.at(field)==prior->at(field),"Prior static/Observer/score changed");
        check(report.at("evidence").size()>=prior->at("evidence").size(),"Old facts dropped");for(std::size_t i=0;i<prior->at("evidence").size();++i)check(report.at("evidence").at(i)==prior->at("evidence").at(i),"Old evidence recomputed/reordered");}
    if(actual){
        constexpr const char* mismatch="Final report differs from accepted existing model/context";
        if(!actual->model)check(trace==traceReportValue(*actual),mismatch);
        else{
            check(actual->request && actual->backend && actual->frozen && actual->model->lifecycle()==Lifecycle::closed,mismatch);
            // Preserve the full value equality check without retaining a second
            // capacity-sized JSON projection. These rows read the one fact model.
            const auto header=reportprojection::frame(*actual,Json::array(),Json::array(),Json::array());
            for(const auto& [key,value]:header.items())if(key!="bindings" && key!="events" && key!="aggregates")check(trace.at(key)==value,mismatch);
            check(trace.at("bindings").size()==actual->model->bindings().size(),mismatch);
            std::size_t index=0;
            for(const auto& [id,b]:actual->model->bindings())check(trace.at("bindings").at(index++)==reportprojection::bindingValue(b,*actual->model),mismatch);
            check(trace.at("events").size()==actual->model->events().size(),mismatch);index=0;
            for(const auto& e:actual->model->events())check(trace.at("events").at(index++)==rawEventValue(e),mismatch);
            const auto expectedAggregates=aggregateTrace(*actual->model);
            check(trace.at("aggregates").size()==expectedAggregates.size(),mismatch);index=0;
            for(const auto& a:expectedAggregates)check(trace.at("aggregates").at(index++)==reportprojection::aggregateValue(a),mismatch);
        }
    }
    check(reportprojection::encodedBytes(trace)+reportprojection::traceEvidenceArrayBytes(report)+reportprojection::encodedBytes(report.at("traceFindings"))+reportprojection::encodedBytes(report.at("limitationScopes"))<=48*1024*1024,"Trace appended JSON hard limit");
    check(reportprojection::appendedBytes(report)<=reportprojection::appendedLimit,"Trace appended JSON hard limit");
}
}
