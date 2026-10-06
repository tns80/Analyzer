#include "trace_report_admission.h"
#include "trace_raw_bytes.h"
#include "trace_failure_report.h"
#include <algorithm>
#include <stdexcept>
namespace analyzer::trace {
using namespace reportprojection;
std::shared_ptr<ReportAdmission> installN9ReportAdmission(SessionModel& model,const Json& prior,TraceReportContext c){
    c.model=&model;auto policy=std::make_shared<ReportAdmission>(prior,std::move(c));model.outputAdmission(policy);return policy;
}
namespace {
Json nullable(const std::optional<std::string>& s){return s?Json(*s):Json(nullptr);}
std::uint64_t content(std::uint64_t n,std::uint64_t tokens){return tokens+(n?n-1:0);}
// A fixed-width size token only. It cannot reach the final producer/hash recipe.
std::string idWidth(){return "t:"+std::string(64,'0');}
std::uint64_t sizingEnvelope(const Json& prior,const Json& trace,const Json& fs){
    Json top={{"diagnostics",Json::array()}};
    for(const auto& d:trace.at("diagnostics"))diagnostic(top,d.at("code"),d.at("severity"),"trace",d.at("message"),d.at("nativeError").is_null()?0:d.at("nativeError").get<DWORD>());
    const Json analysis={{"mode",prior.at("application").at("sha256").is_null()?"runtime_trace":"static_runtime_trace"},
            {"status",trace.at("status")=="complete"?prior.at("analysis").at("status"):Json(traceFailureAnalysisStatus(prior))},
            {"durationMs",prior.at("analysis").at("durationMs")},
            {"stageStatus",{{"trace",trace.at("status")},{"runtimeObservation",prior.at("runtimeObservation").at("status")}}}};
    return additionsBytes(trace,fs,scopes(prior,trace),2,encodedBytes(top.at("diagnostics")),analysis);
}
void utc(const std::string& s){if(!reportUtc(s))throw std::runtime_error("PROTOCOL_ERROR: invalid report UTC");}
template<class M> std::size_t nodes(const M& map) noexcept {
    std::size_t n=0;for(const auto& row:map)n+=sizeof(row)+128+(row.first.capacity()>15?row.first.capacity()+65:0);return n;
}
}
ReportAdmission::ReportAdmission(const Json& prior,TraceReportContext c):prior_(prior),context_(std::move(c)){
    if(!context_.model || !context_.request || !context_.backend || !context_.frozen)throw std::invalid_argument("N9 admission requires existing session references");
    if(context_.request->limits.maxTraceBytes!=appendedLimit)throw std::invalid_argument("Fixed output limit required");
    if(terminalMaximumDelta()>terminalReserve)throw std::logic_error("TERMINAL_RESERVE_REQUIREMENT_CONFLICT");
}
std::string ReportAdmission::findingKey(const BindingRegistration& b){return sha256(Json::array({b.processId,nullable(b.api),b.apiCandidates}).dump());}
ReportAdmission::Control ReportAdmission::control(const SessionModel& m,const BindingState* replacement,const BackendNotice* candidate,std::span<const BindingRegistration> initial)const{
    auto c=context_;c.model=&m;
    Json bindings=Json::array();std::map<std::string,std::vector<const BindingState*>> groups;
    const TraceFailure* error=candidate?std::get_if<TraceFailure>(candidate):nullptr;
    const Loss* loss=candidate?std::get_if<Loss>(candidate):nullptr;bool replaced=false;
    for(const auto& [id,b]:m.bindings()){
        const auto* value=replacement && replacement->registration.bindingId==id?replacement:&b;replaced|=value==replacement;
        bindings.push_back(bindingValue(*value,m,error));groups[findingKey(value->registration)].push_back(value);
    }
    if(replacement && !replaced){bindings.push_back(bindingValue(*replacement,m,error));groups[findingKey(replacement->registration)].push_back(replacement);}
    std::vector<BindingState> proposed;proposed.reserve(initial.size());
    for(const auto& b:initial)if(!m.bindings().contains(b.bindingId)) {
        if(std::any_of(proposed.begin(),proposed.end(),[&](const auto& s){return s.registration.bindingId==b.bindingId;}))continue;
        proposed.push_back(BindingState{b});proposed.back().terminal=b.resolution==Resolution::unresolved;
        bindings.push_back(bindingValue(proposed.back(),m,error));groups[findingKey(b)].push_back(&proposed.back());
    }
    const auto selection=m.selectionProjection(candidate);
    auto trace=frame(c,std::move(bindings),Json::array(),Json::array(),&selection,loss,error);
    trace["loss"]["retainedEvents"]=0; // Its exact digit delta belongs to data_, like the omitted raw array.
    Control out;Json fs=Json::array();
    for(const auto& [key,bs]:groups){const auto old=findings_.find(key);const auto count=old==findings_.end()?0:old->second.refs;
        auto f=findingValue(prior_,c,trace,bs,count!=0,Json::array());
        const auto statusWidth=encodedBytes(Json("not_observed_in_window"));
        out.bytes+=statusWidth-encodedBytes(f.at("status"));
        out.bytes+=encodedBytes(Json("complete"))-encodedBytes(f.at("coverageStatus"));
        if(f.at("limitations").size()==1)out.bytes+=encodedBytes(Json("TRACE_COVERAGE_INCOMPLETE"))+1;
        out.findings.emplace(key,FindingBytes{count,statusWidth});fs.push_back(std::move(f));}
    out.bytes+=sizingEnvelope(prior_,trace,fs);return out;
}
ReportAdmission::Plan ReportAdmission::eventPlan(const SessionModel& m,const TraceEvent& e)const{
    utc(e.entry.observedAt);utc(e.receivedAt);Plan p;p.event=true;
    p.aggregateKey=aggregateHeader(e.entry).aggregateId;p.findingKey=findingKey(m.bindings().at(e.entry.bindingId).registration);
    const auto old=aggregates_.find(p.aggregateKey);const bool fresh=old==aggregates_.end();
    if(!fresh && aggregateCanonicalKey(m.events().at(old->second.first).entry)!=aggregateCanonicalKey(e.entry))throw std::runtime_error("PROTOCOL_ERROR: aggregate hash collision");
    const auto& first=fresh?e.entry:m.events().at(old->second.first).entry;auto a=aggregateHeader(first);
    a.count=fresh?1:old->second.count+1;a.firstObservedAt=first.observedAt;a.lastObservedAt=e.entry.observedAt;
    a.coverageStatus=AggregateCoverage::complete;a.evidenceId=idWidth(); // longest encoded coverage, numeric padding only
    p.aggregate={fresh?m.events().size():old->second.first,m.events().size(),a.count,(fresh?0:old->second.refs)+encodedBytes(Json(e.entry.eventId)),encodedBytes(aggregateValue(a)),encodedBytes(evidenceValue(a,first))};
    const auto raw=encodedBytes(rawEventValue(e))+(m.events().empty()?0:1);
    std::int64_t delta=static_cast<std::int64_t>(raw+p.aggregate.header+p.aggregate.evidence+2*content(a.count,p.aggregate.refs));
    if(fresh){delta+=aggregates_.empty()?0:2;
        const auto f=findings_.at(p.findingKey);delta+=static_cast<std::int64_t>(encodedBytes(Json(idWidth()))+(f.refs?1:0));
    }else{const auto& x=old->second;delta-=static_cast<std::int64_t>(x.header+x.evidence+2*content(x.count,x.refs));}
    delta+=static_cast<std::int64_t>(encodedBytes(Json(m.events().size()+1)))-static_cast<std::int64_t>(encodedBytes(Json(m.events().size())));
    p.data=static_cast<std::uint64_t>(static_cast<std::int64_t>(data_)+delta);return p;
}
ReportAdmission::Decision ReportAdmission::previewEvent(const SessionModel& m,const TraceEvent& e)const{
    const auto p=eventPlan(m,e);const auto value=control_+p.data;return {charge(),value,static_cast<std::int64_t>(value)-static_cast<std::int64_t>(charge()),!blocked_ && fits(value)};
}
bool ReportAdmission::choose(Plan p){const auto value=(p.event?control_:p.control.bytes)+p.data;
    const Decision decision{charge(),value,static_cast<std::int64_t>(value)-static_cast<std::int64_t>(charge()),fits(value)};
    if(decision.accepted && p.event){
        p.finding=&findings_.at(p.findingKey);const auto old=aggregates_.find(p.aggregateKey);
        if(old!=aggregates_.end())p.old=&old->second;
        else{AggregateMap allocation;allocation.emplace(p.aggregateKey,p.aggregate);p.node=allocation.extract(allocation.begin());}
    }
    if(decision.accepted)pending_.emplace(std::move(p));
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
    n9ReadyLedgerMarker("READY_RECEIPT_CREATED",context_.model,this,diagnosticPlanPointer());
#endif
    last_=decision;return last_.accepted;
}
bool ReportAdmission::binding(const SessionModel& m,const BindingRegistration& b){if(blocked_)return false;
    BindingState state{b};state.terminal=b.resolution==Resolution::unresolved;Plan p;p.control=control(m,&state);p.data=data_;return choose(std::move(p));}
bool ReportAdmission::ready(const SessionModel& m,std::span<const BindingRegistration> bs){if(blocked_)return false;
    Plan p;p.control=control(m,nullptr,nullptr,bs);p.data=data_;
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
    n9ReadyLedgerMarker("READY_PLAN_STAGED",&m,this,&p);
#endif
    return choose(std::move(p));}
ReportAdmission::Decision ReportAdmission::previewCoverage(const SessionModel& m,const Coverage& c)const{
    utc(c.window.activeFrom);if(c.window.activeUntil)utc(*c.window.activeUntil);
    auto b=m.bindings().at(c.bindingId);if(b.windows.empty())b.windows.push_back(c.window);else b.windows.back()=c.window;
    b.recording=!c.window.activeUntil;b.terminal=c.window.activeUntil.has_value();b.status=c.status;const BackendNotice n=c;
    const auto ctl=control(m,&b,&n);const auto value=ctl.bytes+data_;
    return {charge(),value,static_cast<std::int64_t>(value)-static_cast<std::int64_t>(charge()),fits(value)};
}
bool ReportAdmission::coverage(const SessionModel& m,const Coverage& c){
    if(blocked_ && !c.window.activeUntil)return false;
    utc(c.window.activeFrom);if(c.window.activeUntil)utc(*c.window.activeUntil);
    auto b=m.bindings().at(c.bindingId);if(b.windows.empty())b.windows.push_back(c.window);else b.windows.back()=c.window;
    b.recording=!c.window.activeUntil;b.terminal=c.window.activeUntil.has_value();b.status=c.status;const BackendNotice n=c;
    Plan p;p.control=control(m,&b,&n);p.data=data_;return choose(std::move(p));
}
bool ReportAdmission::event(const SessionModel& m,const TraceEvent& e){if(blocked_)return false;return choose(eventPlan(m,e));}
bool ReportAdmission::notice(const SessionModel& m,const BackendNotice& n){
    const auto* f=std::get_if<TraceFailure>(&n);if(f && f->message.size()>2048)throw std::runtime_error("PROTOCOL_ERROR: diagnostic message bound");
    std::optional<BindingState> b;
    if(f && f->bindingId && (f->code==FailureCode::api_unavailable || f->code==FailureCode::hook_install_failed)){
        b=m.bindings().at(*f->bindingId);b->status=BindingStatus::failed;b->terminal=true;b->recording=false;
    }
    Plan p;p.control=control(m,b?&*b:nullptr,&n);p.data=data_;return choose(std::move(p));
}
void ReportAdmission::committed(const SessionModel&) noexcept {
    // No pending receipt is an internal precondition failure, never a mutation.
    if(!pending_)return;
    auto& plan=*pending_;
    if(plan.event){
        if(plan.old)*plan.old=plan.aggregate;
        else{aggregates_.insert(std::move(plan.node));++plan.finding->refs;}
        data_=plan.data;
    }else{control_=plan.control.bytes;findings_.swap(plan.control.findings);data_=plan.data;}
    #if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
    n9ReadyLedgerMarker("READY_LEDGER_COMMITTED",context_.model,this,diagnosticPlanPointer());
#endif
    pending_.reset(); // destroy/release only; never default-construct a map
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
    n9ReadyLedgerMarker("READY_RECEIPT_DTOR",context_.model,this,nullptr);
#endif
}
void ReportAdmission::reset(const SessionModel& m){
    if(!m.events().empty() || !m.bindings().empty())throw std::logic_error("Policy installation precedes the first registration");
    auto x=control(m);findings_.swap(x.findings);control_=x.bytes;
}
void ReportAdmission::changed(const SessionModel& m) noexcept {
    blocked_|=std::any_of(m.diagnostics().begin(),m.diagnostics().end(),[](const auto& x){return x.code==FailureCode::trace_budget_exceeded;});
}
std::size_t ReportAdmission::residentBytes()const noexcept{
    // Pinned MSVC sentinel storage includes the value-shaped node even when
    // its value is not initialized. Three resident heads plus one optional
    // prepared Control head are separately charged, not hidden per-node slack.
    static_assert(sizeof(std::_Tree_node<AggregateMap::value_type,void*>)+64<=256);
    static_assert(sizeof(std::_Tree_node<decltype(findings_)::value_type,void*>)+64<=256);
    static_assert(sizeof(std::_Tree_node<decltype(refusedPerProcess_)::value_type,void*>)+64<=256);
    const auto str=[](const std::string& s){return s.capacity()>15?s.capacity()+65:0;};
    const auto opt=[&](const std::optional<std::string>& s){return s?str(*s):0;};
    std::size_t n=sizeof(*this)+128+3*256+nodes(aggregates_)+nodes(findings_)+nodes(refusedPerProcess_);
    if(pending_)n+=str(pending_->aggregateKey)+str(pending_->findingKey);
    n+=opt(context_.startedAt)+opt(context_.completedAt)+opt(context_.recordingStartedAt)+opt(context_.recordingEndedAt);
    n+=context_.cleanup.affectedProcessIds.capacity()*sizeof(std::string)+64;
    for(const auto& id:context_.cleanup.affectedProcessIds)n+=str(id);
    for(const auto* list:{&context_.failures,&context_.cleanup.diagnostics}){
        n+=list->capacity()*sizeof(TraceFailure)+64;for(const auto& f:*list)n+=str(f.message)+opt(f.processId)+opt(f.bindingId);
    }return n;
}
std::size_t ReportAdmission::pendingResidentBytes()const noexcept{return pending_?256+nodes(pending_->control.findings)+(pending_->node?sizeof(std::pair<const std::string,AggregateBytes>)+128+pending_->node.key().capacity()+65:0):0;}
std::optional<std::uint64_t> ReportAdmission::refusedEvent(const EventEntry& e){
    const auto h=sha256(e.eventId);std::array<unsigned char,32> receipt{};
    for(std::size_t i=0;i<32;++i)receipt[i]=static_cast<unsigned char>(std::stoul(h.substr(i*2,2),nullptr,16));
    if(std::find(refused_.begin(),refused_.begin()+refusedCount_,receipt)!=refused_.begin()+refusedCount_)return {};
    if(refusedCount_==refused_.size())return {}; // Keep the proven lower bound; lossUnknown remains true.
    auto [counter,inserted]=refusedPerProcess_.try_emplace(e.processId,0);
    refused_[refusedCount_++]=receipt;return ++counter->second;
}
std::uint64_t ReportAdmission::reconcile(const Json& report)const{
    const auto actual=appendedBytes(report);if(actual>charge()+terminalReserve || actual>appendedLimit)throw std::runtime_error("Report admission final bound violated");return actual;
}
#ifdef ANALYZER_TESTING
// Ephemeral readonly TEST_ONLY fingerprint of accounting metadata, not a fact
// registry/store; never available to the public report producer.
std::string ReportAdmission::committedFingerprint()const {
    Json value={{"control",control_},{"data",data_},{"blocked",blocked_},{"aggregates",Json::array()},{"findings",Json::array()},{"refused",Json::array()},{"processCounters",Json::array()}};
    for(const auto& [key,a]:aggregates_)value["aggregates"].push_back(Json::array({key,a.first,a.last,a.count,a.refs,a.header,a.evidence}));
    for(const auto& [key,f]:findings_)value["findings"].push_back(Json::array({key,f.refs,f.statusBytes}));
    for(std::size_t i=0;i<refusedCount_;++i)value["refused"].push_back(refused_[i]);
    for(const auto& [key,count]:refusedPerProcess_)value["processCounters"].push_back(Json::array({key,count}));
    return sha256(value.dump());
}
#endif
std::uint64_t ReportAdmission::terminalMaximumDelta(){
    // Current fixed N9 producer: one outer driver catch; one global cleanup
    // diagnostic; at most two distinct fixed budget summaries and one model
    // rejection summary. Normal incoming diagnostics are admission transactions.
    // Full objects/array elements are counted, not just their shorter deltas.
    std::string longest;Json allCodes=Json::array();
    for(int i=0;i<=static_cast<int>(FailureCode::process_budget);++i){auto c=codeName(static_cast<FailureCode>(i));allCodes.push_back(c);if(c.size()>longest.size())longest=c;}
    std::uint64_t n=0;
    const auto diagnosticCharge=[&](const std::string& message){
        TraceFailure f{FailureCode::backend_policy_rejected,Stage::transport,"p:4294967295:18446744073709551615","tb:"+std::string(64,'f'),UINT32_MAX,message};
        auto d=diagnosticValue(f);d["code"]=longest;
        Json top={{"diagnostics",Json::array()}};diagnostic(top,longest,"error","trace",message,UINT32_MAX);
        n+=encodedBytes(d)+1+encodedBytes(top.at("diagnostics").at(0))+1;
    };
    diagnosticCharge(std::string(2048,'\x01')); // maximal JSON expansion of a valid UTF8 message
    diagnosticCharge("Revision4 derived-output admission ceiling reached");
    diagnosticCharge("Raw event count/UTF8 byte or normalized owned-buffer limit reached");
    diagnosticCharge(std::string(128,'x')); // longest fixed model rejection is shorter than128 ASCII bytes
    diagnosticCharge("Owned worker cleanup was not confirmed within the absolute deadline");
    Json target=Json{{"status","partial"},{"reasonCodes",Json::array({longest,longest,longest,longest})}};
    n+=16*(encodedBytes(target)+1); // budget, cleanup, rejection and final driver reason; existing reasons are charged
    n+=16*(encodedBytes(Json{{"reasonCode",longest}})+1); // unattempted prefix only; candidate17+ stays PROCESS_BUDGET
    Json ids=Json::array();for(unsigned i=0;i<16;++i)ids.push_back("p:4294967295:18446744073709551615");
    n+=encodedBytes(Json{{"cleanup",{{"status","unconfirmed"},{"processIds",ids},{"diagnosticCodes",allCodes}}}});
    n+=encodedBytes(Json{{"loss",{{"droppedKnown",UINT64_MAX},{"internalSuppressed",UINT64_MAX},{"lossUnknown",true},{"stoppedByBudget",true},{"reasons",allCodes}}}});
    n+=encodedBytes(Json{{"status","complete"},{"startedAt","9999-12-31T23:59:59.999Z"},{"completedAt","9999-12-31T23:59:59.999Z"},
        {"recordingStartedAt","9999-12-31T23:59:59.999Z"},{"recordingEndedAt","9999-12-31T23:59:59.999Z"},
        {"analysis",{{"status","complete"},{"durationMs",UINT64_MAX},{"stageStatus",{{"trace","complete"}}}}}});
    n+=2*(encodedBytes(Json("TRACE_DATA_LOSS"))+1)+encodedBytes(Json{{"code","TRACE_DATA_LOSS"},{"scope","trace"}})+1;
    // No new bindings/windows/events on this terminal-only path. Unknown closes
    // remain null; aggregate/finding maxima were charged during normal admission.
    return n;
}
}
