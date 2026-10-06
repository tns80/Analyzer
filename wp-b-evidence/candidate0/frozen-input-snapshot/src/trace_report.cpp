#include "trace_report.h"
#include "trace_report_projection.h"
#include "trace_raw_bytes.h"
#include "trace_failure_report.h"
#include <algorithm>
#include <map>
#include <set>

namespace analyzer::trace {
namespace reportprojection {
template<class T> Json optional(const std::optional<T>& v){return v?Json(*v):Json(nullptr);}
const char* architecture(Architecture a){return a==Architecture::x64?"x64":a==Architecture::x86?"x86":"unsupported";}
const char* caller(CallerStatus c){return c==CallerStatus::matched?"matched":c==CallerStatus::failed?"failed":"unknown";}
const char* context(TimezoneContext c){return c==TimezoneContext::system_default_requested?"system_default_requested":c==TimezoneContext::explicit_argument?"explicit_argument":c==TimezoneContext::not_applicable?"not_applicable":"unknown";}
const char* resolution(Resolution r){return r==Resolution::export_address?"export_address":r==Resolution::forwarder_resolved?"forwarder_resolved":r==Resolution::resolved_address_chain_unknown?"resolved_address_chain_unknown":"unresolved";}
const char* bindingStatus(BindingStatus s){return s==BindingStatus::active_window?"active_window":s==BindingStatus::partial?"partial":s==BindingStatus::failed?"failed":"unavailable";}
const char* stage(Stage s){switch(s){case Stage::prepare:return "prepare";case Stage::attach:return "attach";case Stage::identity:return "identity";case Stage::hook:return "hook";case Stage::collect:return "collect";case Stage::transport:return "transport";case Stage::stop:return "stop";case Stage::export_report:return "export";}throw std::invalid_argument("Invalid diagnostic stage");}
Json codes(const std::vector<FailureCode>& values){Json a=Json::array();for(auto c:values)if(std::find(a.begin(),a.end(),codeName(c))==a.end())a.push_back(codeName(c));return a;}
Json diagnosticValue(const TraceFailure& f){return {{"code",codeName(f.code)},{"severity","error"},{"stage",stage(f.stage)},{"message",f.message},{"nativeError",optional(f.nativeError)},{"processId",optional(f.processId)},{"bindingId",optional(f.bindingId)}};}
Json descriptorValue(const BackendDescriptor& d){Json arch=Json::array();for(auto a:d.targetArchitectures)arch.push_back(architecture(a));return {{"id",descriptorId(d)},{"name",d.name},{"version",d.version},{"buildId",d.buildId},{"policyId",d.policyId},{"hostArchitecture",d.hostArchitecture},{"targetArchitectures",arch},{"agentBuildHash",d.agentBuildHash}};}
Json targetValue(const TargetResult& t){const auto& i=t.identity;return {{"processId",i.processId},{"pid",i.pid},{"creationTimeTicks",i.creationTimeTicks},{"processPath",i.path},{"runtimeArchitecture",architecture(i.runtimeArchitecture)},{"processEvidenceId",i.processEvidenceId},{"status",t.status==TargetStatus::recorded?"recorded":t.status==TargetStatus::partial?"partial":"failed"},{"reasonCodes",codes(t.reasonCodes)}};}
Json windowValue(const CoverageWindow& w){return {{"activeFrom",w.activeFrom},{"activeUntil",optional(w.activeUntil)},{"sequenceFirst",optional(w.sequenceFirst)},{"sequenceLast",optional(w.sequenceLast)},{"complete",w.complete}};}
Json bindingValue(const BindingState& state,const SessionModel& model,const TraceFailure* extra){const auto& b=state.registration;Json chain=Json::array(),windows=Json::array(),reasons=Json::array();
    for(const auto& f:b.forwarderChain)chain.push_back({{"module",f.module},{"symbol",f.symbol},{"forwarderTarget",f.forwarderTarget}});
    for(const auto& w:state.windows)windows.push_back(windowValue(w));
    for(const auto& e:model.diagnostics())if(e.bindingId==b.bindingId && std::find(reasons.begin(),reasons.end(),codeName(e.code))==reasons.end())reasons.push_back(codeName(e.code));
    if(extra && extra->bindingId==b.bindingId && std::find(reasons.begin(),reasons.end(),codeName(extra->code))==reasons.end())reasons.push_back(codeName(extra->code));
    const bool incomplete=std::any_of(state.windows.begin(),state.windows.end(),[](const auto& w){return !w.complete || !w.activeUntil;});
    const auto finalStatus=state.status==BindingStatus::active_window && incomplete?BindingStatus::partial:state.status;
    return {{"bindingId",b.bindingId},{"processId",b.processId},{"processEvidenceId",b.processEvidenceId},{"api",optional(b.api)},{"apiCandidates",b.apiCandidates},{"apiModule",optional(b.apiModule)},
        {"exportModule",optional(b.exportModule)},{"exportModulePath",optional(b.exportModulePath)},{"implementationModule",optional(b.implementationModule)},{"implementationModulePath",optional(b.implementationModulePath)},
        {"address",optional(b.address)},{"generation",b.generation},{"resolution",resolution(b.resolution)},{"forwarderChain",chain},{"status",bindingStatus(finalStatus)},{"reasonCodes",reasons},{"windows",windows}};
}
Json aggregateValue(const TraceAggregate& a){return {{"aggregateId",a.aggregateId},{"sessionId",a.sessionId},{"processId",a.processId},{"tid",a.tid},{"bindingId",a.bindingId},{"api",optional(a.api)},{"apiCandidates",a.apiCandidates},
    {"callerAddress",optional(a.callerAddress)},{"callerModulePath",optional(a.callerModulePath)},{"callerGeneration",optional(a.callerGeneration)},{"callerStatus",caller(a.callerStatus)},{"timezoneContext",context(a.timezoneContext)},
    {"eventIds",a.eventIds},{"count",a.count},{"countMeaning",a.countMeaning},{"firstObservedAt",a.firstObservedAt},{"lastObservedAt",a.lastObservedAt},{"coverageStatus",a.coverageStatus==AggregateCoverage::complete?"complete":a.coverageStatus==AggregateCoverage::partial?"partial":"unknown"},{"evidenceId",a.evidenceId}};}
Json evidenceValue(const TraceAggregate& a,const EventEntry& e){return {{"id",a.evidenceId},{"source","trace"},{"kind","api_entry_observed"},{"method","function_entry_interception"},
    {"subject",{{"processId",a.processId},{"pid",e.pid},{"tid",a.tid},{"bindingId",a.bindingId}}},{"observation",{{"sessionId",a.sessionId},{"firstObservedAt",a.firstObservedAt},{"lastObservedAt",a.lastObservedAt}}},
    {"value",{{"aggregateId",a.aggregateId},{"eventIds",a.eventIds},{"count",a.count},{"api",optional(a.api)},{"apiCandidates",a.apiCandidates},{"timezoneContext",context(a.timezoneContext)},{"callerStatus",caller(a.callerStatus)}}},
    {"meaning","api_entry_observed_in_window"},{"provenance",{{"backendDescriptorId",e.provenance.backendDescriptorId},{"processEvidenceId",e.processEvidenceId}}}};}
std::string status(const TraceReportContext& c,const SelectionProjection* forecast=nullptr){const auto value=forecast?forecast->status:c.model?c.model->status():SessionStatus::failed;return !c.model || value==SessionStatus::failed?"failed":value==SessionStatus::partial || c.selectionIncomplete || !c.failures.empty() || c.cleanup.status!=CleanupStatus::complete?"partial":"complete";}
Json lossValue(const SessionModel* m,const Loss* extra,const TraceFailure* failure,std::size_t eventDelta){Json reasons=Json::array();std::map<std::string,std::uint64_t> lower,suppressed;bool unknown=false,budget=false;
    const auto consume=[&](const Loss& l){
        // Counters with no interval/record identity cannot safely be added for
        // the same process. Keep a proven lower bound and flag uncertainty.
        if(lower.contains(l.processId) && l.droppedKnown.value_or(0))unknown=true;
        lower[l.processId]=(std::max)(lower[l.processId],l.droppedKnown.value_or(0));
        suppressed[l.processId]=(std::max)(suppressed[l.processId],l.internalSuppressed);unknown|=l.lossUnknown;
        for(auto code:l.reasonCodes){if(std::find(reasons.begin(),reasons.end(),codeName(code))==reasons.end())reasons.push_back(codeName(code));budget|=code==FailureCode::trace_budget_exceeded;}
    }
    ;if(m)for(const auto& l:m->losses())consume(l);if(extra)consume(*extra);
    if(failure)budget|=failure->code==FailureCode::trace_budget_exceeded;
    std::uint64_t known=0,internal=0;
    for(const auto& [p,n]:lower){if(n>UINT64_MAX-known){known=UINT64_MAX;unknown=true;}else known+=n;}
    for(const auto& [p,n]:suppressed){if(n>UINT64_MAX-internal){internal=UINT64_MAX;unknown=true;}else internal+=n;}
    if(m)for(const auto& e:m->diagnostics())budget|=e.code==FailureCode::trace_budget_exceeded;
    return {{"retainedEvents",m?m->events().size()+eventDelta:0},{"droppedKnown",known},{"lossUnknown",unknown},{"internalSuppressed",internal},{"stoppedByBudget",budget},{"reasons",reasons}};
}
Json findingValue(const Json& prior,const TraceReportContext& c,const Json& trace,
    const std::vector<const BindingState*>& bs,bool entries,Json tids){const auto& first=bs.front()->registration;std::vector<CoverageWindow> windows;std::set<std::string> bindingIds;
        bool failed=false,unavailable=true,otherFailure=false,knownLoss=false,unknownLoss=false;
        Json sids=Json::array(),rids=Json::array(),limits=Json::array();bool exact=false,named=false,reliableModulePath=false;
        for(const auto* b:bs){bindingIds.insert(b->registration.bindingId);windows.insert(windows.end(),b->windows.begin(),b->windows.end());failed|=b->status==BindingStatus::failed;unavailable&=b->status==BindingStatus::unavailable;}
        for(const auto& e:c.model->diagnostics())if(!e.processId || *e.processId==first.processId)otherFailure=true;
        for(const auto& t:c.model->targets())if(t.identity.processId==first.processId && t.status!=TargetStatus::recorded)otherFailure=true;
        for(const auto& l:c.model->losses())if(l.processId==first.processId){knownLoss|=l.droppedKnown.value_or(0)!=0;unknownLoss|=l.lossUnknown;}
        // The public loss summary cannot authenticate an unscoped loss as
        // belonging exclusively to another process. Do not emit negative claims.
        knownLoss|=trace.at("loss").at("droppedKnown")!=0;
        unknownLoss|=trace.at("loss").at("lossUnknown").get<bool>();
        otherFailure|=c.selectionIncomplete || !c.failures.empty();
        const bool full=notObservedWindowEligible(windows,c.cleanup.status,knownLoss,unknownLoss,otherFailure,0);
        for(const auto& e:prior.at("evidence")){
            if(e.at("source")=="static" && e.value("method","")=="pe_import" && e.at("value").is_object()){
                const auto& v=e.at("value");const auto dll=v.value("dll","");bool moduleMatch=false;
                for(const auto* b:bs)moduleMatch|=dll==b->registration.apiModule.value_or("") || dll==b->registration.exportModule.value_or("");
                if(moduleMatch){if(v.contains("name") && v.at("name").is_string() && std::find(first.apiCandidates.begin(),first.apiCandidates.end(),v.at("name").get<std::string>())!=first.apiCandidates.end()){sids.push_back(e.at("id"));exact=true;}
                    else if(e.value("key","")=="import_dll"){sids.push_back(e.at("id"));named=true;}}
            }else if(e.at("source")=="runtime" && e.at("subject").at("processId")==first.processId){
                if(e.at("kind")=="process_presence")rids.push_back(e.at("id"));
                else if(e.at("kind")=="module_presence" && e.at("value").at("path").is_string())for(const auto* b:bs)
                    if(!e.at("value").at("path").is_null() && (e.at("value").at("path")==optional(b->registration.implementationModulePath) || e.at("value").at("path")==optional(b->registration.exportModulePath))){rids.push_back(e.at("id"));reliableModulePath=true;break;}
            }
        }
        const auto findingStatus=entries?"observed":unavailable?"unavailable":windows.empty()?(failed?"failed":"unknown"):full?"not_observed_in_window":"partial";
        if(!full)limits.push_back("TRACE_COVERAGE_INCOMPLETE");limits.push_back("TRACE_PROFILE_LIMITED");
        return Json({{"processId",first.processId},{"api",optional(first.api)},{"apiCandidates",first.apiCandidates},{"status",findingStatus},{"coverageStatus",windows.empty()?"unknown":full?"complete":"partial"},
            {"traceEvidenceIds",tids},{"staticEvidenceIds",sids},{"runtimeEvidenceIds",rids},{"correlationKind",exact && reliableModulePath?"exact_symbol_and_binding_alias":exact || named?"name_only":"none"},{"limitations",limits}});
}
Json findings(const Json& prior,const TraceReportContext& c,const Json& trace){
    Json output=Json::array();if(!c.model)return output;
    std::map<std::string,std::vector<const BindingState*>> groups;
    for(const auto& [id,b]:c.model->bindings())groups[Json::array({b.registration.processId,optional(b.registration.api),b.registration.apiCandidates}).dump()].push_back(&b);
    const auto aggregates=aggregateTrace(*c.model);
    for(const auto& [key,bs]:groups){Json tids=Json::array();std::set<std::string> ids;for(const auto* b:bs)ids.insert(b->registration.bindingId);
        for(const auto& a:aggregates)if(ids.contains(a.bindingId))tids.push_back(a.evidenceId);
        const bool entries=!tids.empty();output.push_back(findingValue(prior,c,trace,bs,entries,std::move(tids)));
    }return output;
}
}
using namespace reportprojection;
Json reportprojection::frame(const TraceReportContext& c,Json bindings,Json events,Json aggregates,const SelectionProjection* forecast,const Loss* extraLoss,const TraceFailure* failure,std::size_t eventDelta){
    const auto& l=c.request?c.request->limits:c.limits;Json targets=Json::array(),excluded=Json::array(),diagnostics=Json::array();
    if(c.model){for(const auto& t:(forecast?forecast->targets:c.model->targets()))targets.push_back(targetValue(t));for(const auto& e:(forecast?forecast->excluded:c.model->excluded()))excluded.push_back({{"processId",e.identity.processId},{"pid",e.identity.pid},{"reasonCode",codeName(e.reasonCode)}});
        for(const auto& e:c.model->diagnostics())diagnostics.push_back(diagnosticValue(e));
    }else if(c.frozen){const auto reason=c.failures.empty()?FailureCode::backend_unavailable:c.failures.front().code;
        for(std::size_t i=0;i<c.frozen->candidates.size();++i){const auto& t=c.frozen->candidates[i];excluded.push_back({{"processId",t.processId},{"pid",t.pid},{"reasonCode",codeName(i>=16?FailureCode::process_budget:reason)}});}}
    if(failure)diagnostics.push_back(diagnosticValue(*failure));
    for(const auto& e:c.failures)if(std::find(diagnostics.begin(),diagnostics.end(),diagnosticValue(e))==diagnostics.end())diagnostics.push_back(diagnosticValue(e));
    for(const auto& e:c.cleanup.diagnostics)if(std::find(diagnostics.begin(),diagnostics.end(),diagnosticValue(e))==diagnostics.end())diagnostics.push_back(diagnosticValue(e));
    const auto scope=c.request?c.request->scope:c.scope;
    const auto loss=lossValue(c.model,extraLoss,failure,eventDelta);Json limitations={"INSTRUMENTED_TRACE","TRACE_WINDOW_LIMITED","STARTUP_ACTIVITY_NOT_CAPTURED","CACHED_TIMEZONE_MAY_HIDE_READS","CHILD_PROPAGATION_DISABLED","CALLER_IS_IMMEDIATE_RETURN_ADDRESS","TRACE_PROFILE_LIMITED","REGISTRY_TRACE_DEFERRED","REPORT_CONTAINS_LOCAL_PATHS","REPORT_CONTAINS_PROCESS_ADDRESSES","NO_TIMEZONE_SPOOF","CRT_CACHE_AND_STATIC_LINK_NOT_EXCLUDED","API_ENTRY_NOT_SUCCESS_OR_BUSINESS_COUNT"};
    if(loss.at("droppedKnown")!=0 || loss.at("lossUnknown")==true)limitations.push_back("TRACE_DATA_LOSS");
    return {{"specVersion",specVersion},{"profile","tz-core-1"},{"status",status(c,forecast)},{"sessionId",c.request?Json(c.request->sessionId):Json(nullptr)},
        {"startedAt",c.request?optional(c.startedAt):Json(nullptr)},{"completedAt",c.request?optional(c.completedAt):Json(nullptr)},{"backend",c.backend?descriptorValue(*c.backend):Json(nullptr)},
        {"selection",{{"rootProcessId",c.frozen && !c.frozen->candidates.empty()?Json(c.frozen->candidates.front().processId):Json(nullptr)},{"scope",scope==Scope::root?"root":"existing-tree"},{"frozenAt",c.frozen?Json(c.frozen->frozenAt):Json(nullptr)},{"targets",std::move(targets)},{"excluded",std::move(excluded)},{"childPropagation","disabled"}}},
        {"limits",{{"durationMs",l.durationMs},{"maxEvents",l.maxEvents},{"maxRawBytes",l.maxRawBytes},{"maxTraceBytes",l.maxTraceBytes},{"maxProcesses",l.maxProcesses},{"prepareTimeoutMs",l.prepareTimeoutMs},{"cleanupTimeoutMs",l.cleanupTimeoutMs}}},
        // These are owned projections, not model facts. Transferring them avoids
        // full-size duplicates during normal high-capacity final production.
        {"recordingStartedAt",optional(c.recordingStartedAt)},{"recordingEndedAt",optional(c.recordingEndedAt)},{"bindings",std::move(bindings)},{"events",std::move(events)},{"aggregates",std::move(aggregates)},{"loss",loss},
        {"cleanup",{{"status",c.cleanup.status==CleanupStatus::complete?"complete":c.cleanup.status==CleanupStatus::unconfirmed?"unconfirmed":"not_run"},{"processIds",c.cleanup.affectedProcessIds},{"diagnosticCodes",codes([&]{std::vector<FailureCode> codes;for(const auto& e:c.cleanup.diagnostics)codes.push_back(e.code);return codes;}())}}},
        {"diagnostics",std::move(diagnostics)},{"limitations",std::move(limitations)}};
}

Json traceReportValue(const TraceReportContext& c){
    if(c.model && (!c.request || !c.backend || !c.frozen || c.model->lifecycle()!=Lifecycle::closed))throw std::invalid_argument("Report requires the closed existing session and actual selection/descriptor");
    Json bindings=Json::array(),events=Json::array(),aggregates=Json::array();
    if(c.model){for(const auto& [id,b]:c.model->bindings())bindings.push_back(bindingValue(b,*c.model));for(const auto& e:c.model->events())events.push_back(rawEventValue(e));for(const auto& a:aggregateTrace(*c.model))aggregates.push_back(aggregateValue(a));}
    return frame(c,std::move(bindings),std::move(events),std::move(aggregates));
}
Json reportprojection::scopes(const Json& prior,const Json& trace){Json out=Json::array();
    for(const auto& code:prior.at("limitations")){const auto text=code.get<std::string>();const auto level=text=="REPORT_CONTAINS_LOCAL_PATHS"?"report":text.starts_with("SNAPSHOT") || text.starts_with("MODULE_") || text.starts_with("TREE_") || text.starts_with("SHORT_LIVED") || text.starts_with("PATH_NOT_MEMORY")?"runtime":"static";out.push_back({{"code",text},{"scope",level}});}
    for(const auto& code:trace.at("limitations"))out.push_back({{"code",code},{"scope","trace"}});return out;
}
std::uint64_t reportprojection::traceEvidenceArrayBytes(const Json& report){
    std::uint64_t n=2,count=0;for(const auto& e:report.at("evidence"))if(e.at("source")=="trace"){n+=encodedBytes(e)+(count++?1:0);}return n;
}
std::uint64_t reportprojection::additionsBytes(const Json& trace,const Json& findings,const Json& scoped,
    std::uint64_t evidenceBytes,std::uint64_t diagnosticBytes,const Json& analysis){
    // One canonical field set for preview/final reconciliation. Each value
    // uses the actual JSON serializer; no large duplicate sizing document.
    const std::pair<const char*,std::uint64_t> fields[]={
        {"trace",encodedBytes(trace)},{"traceFindings",encodedBytes(findings)},{"limitationScopes",encodedBytes(scoped)},
        {"evidence",evidenceBytes},{"diagnostics",diagnosticBytes},{"limitations",encodedBytes(trace.at("limitations"))},{"analysis",encodedBytes(analysis)}};
    std::uint64_t n=2+std::size(fields)-1;for(const auto& [key,value]:fields)n+=encodedBytes(Json(key))+1+value;return n;
}
std::uint64_t reportprojection::appendedBytes(const Json& report){
    std::uint64_t diagnostics=2,count=0;for(const auto& d:report.at("diagnostics"))if(d.at("stage")=="trace")diagnostics+=encodedBytes(d)+(count++?1:0);
    const auto& trace=report.at("trace");
    const Json analysis={{"mode",report.at("analysis").at("mode")},{"status",report.at("analysis").at("status")},{"durationMs",report.at("analysis").at("durationMs")},
        {"stageStatus",{{"trace",trace.at("status")},{"runtimeObservation",report.at("runtimeObservation").at("status")}}}};
    return additionsBytes(trace,report.at("traceFindings"),report.at("limitationScopes"),traceEvidenceArrayBytes(report),diagnostics,analysis);
}
Result finalizeTraceReport(Result prior,const TraceReportContext& c){const auto original=prior.report;
    auto trace=traceReportValue(c);auto& report=prior.report;
    report["schemaVersion"]=1;report["schemaRevision"]=4;report["analyzerVersion"]="0.3.0";report["capabilities"]["apiTrace"]=true;
    report["analysis"]["mode"]=!report.at("application").at("sha256").is_null()?"static_runtime_trace":"runtime_trace";
    if(!report["analysis"]["stageStatus"].contains("runtimeObservation"))report["analysis"]["stageStatus"]["runtimeObservation"]=report.at("runtimeObservation").at("status");
    report["analysis"]["stageStatus"]["trace"]=trace.at("status");
    if(c.model)applyFinalTraceStatus(prior,*c.model);
    if(trace.at("status")!="complete")applyTraceFailureStatus(prior,trace.at("status")=="failed"?SessionStatus::failed:SessionStatus::partial);
    report["traceFindings"]=findings(original,c,trace);report["limitationScopes"]=scopes(original,trace);
    if(c.model){const auto ag=aggregateTrace(*c.model);for(const auto& a:ag){const auto found=std::find_if(c.model->events().begin(),c.model->events().end(),[&](const auto& e){return e.entry.eventId==a.eventIds.front();});report["evidence"].push_back(evidenceValue(a,found->entry));}}
    for(const auto& code:trace.at("limitations"))if(std::find(report["limitations"].begin(),report["limitations"].end(),code)==report["limitations"].end())report["limitations"].push_back(code);
    for(const auto& error:trace.at("diagnostics"))diagnostic(report,error.at("code"),error.at("severity"),"trace",error.at("message"),error.at("nativeError").is_null()?0:error.at("nativeError").get<DWORD>());
    if(prior.exitCode!=2 && prior.exitCode!=3 && prior.exitCode!=4 && prior.exitCode!=5 && prior.exitCode!=6)prior.exitCode=trace.at("status")=="complete" && report.at("analysis").at("status")!="failed"?0:8;
    report["trace"]=std::move(trace);
    validateTraceReport(report,&original,&c,c.frozen?&c.frozen->candidates:nullptr);
    return prior;
}
std::string serializeTraceReport(const Json& report){
    // Count with the same canonical serializer, then allocate the final output
    // once. A large dump() growth step otherwise retains old+new byte buffers.
    const auto size=reportprojection::encodedBytes(report);std::string bytes;
    if(size>=bytes.max_size())throw std::length_error("Trace report serialization size");
    bytes.reserve(static_cast<std::size_t>(size)+1);
    class StringSink final:public std::streambuf {
        std::string& bytes_;
    public:explicit StringSink(std::string& bytes):bytes_(bytes){}
    protected:
        std::streamsize xsputn(const char* p,std::streamsize n)override{bytes_.append(p,static_cast<std::size_t>(n));return n;}
        int_type overflow(int_type ch)override{if(!traits_type::eq_int_type(ch,traits_type::eof()))bytes_.push_back(traits_type::to_char_type(ch));return traits_type::not_eof(ch);}
    } sink(bytes);
    std::ostream output(&sink);output.exceptions(std::ios::badbit|std::ios::failbit);
    output<<report;
    if(bytes.size()!=size)throw std::logic_error("Trace report serializer byte count disagreement");
    bytes.push_back('\n');return bytes;
}
}
