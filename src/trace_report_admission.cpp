#include "trace_report_admission.h"
#include "trace_raw_bytes.h"
#include <algorithm>
#include <stdexcept>
namespace analyzer::trace {
using namespace reportprojection;
namespace {
Json nullable(const std::optional<std::string>& s){return s?Json(*s):Json(nullptr);}
std::uint64_t content(std::uint64_t n,std::uint64_t tokens){return tokens+(n?n-1:0);}
// A fixed-width size token only. It cannot reach the final producer/hash recipe.
std::string idWidth(){return "t:"+std::string(64,'0');}
Json sizingEnvelope(const Json& prior,const Json& trace,Json fs){
    Json top={{"diagnostics",Json::array()}};
    for(const auto& d:trace.at("diagnostics"))diagnostic(top,d.at("code"),d.at("severity"),"trace",d.at("message"),d.at("nativeError").is_null()?0:d.at("nativeError").get<DWORD>());
    return {{"trace",trace},{"traceFindings",std::move(fs)},{"limitationScopes",scopes(prior,trace)},
        {"evidence",Json::array()},{"diagnostics",top.at("diagnostics")},{"limitations",trace.at("limitations")},
        {"analysis",{{"mode",prior.at("application").at("sha256").is_null()?"runtime_trace":"static_runtime_trace"},
            {"status",trace.at("status")=="complete"?prior.at("analysis").at("status"):Json("partial")},
            {"durationMs",prior.at("analysis").at("durationMs")},
            {"stageStatus",{{"trace",trace.at("status")},{"runtimeObservation",prior.at("runtimeObservation").at("status")}}}}}};
}
void utc(const std::string& s){if(!reportUtc(s))throw std::runtime_error("PROTOCOL_ERROR: invalid report UTC");}
}
ReportAdmission::ReportAdmission(const Json& prior,TraceReportContext c):prior_(prior),context_(std::move(c)){
    if(!context_.model || !context_.request || !context_.backend || !context_.frozen)throw std::invalid_argument("N9 admission requires existing session references");
    if(context_.request->limits.maxTraceBytes!=appendedLimit)throw std::invalid_argument("Fixed output limit required");
}
std::string ReportAdmission::findingKey(const BindingRegistration& b){return sha256(Json::array({b.processId,nullable(b.api),b.apiCandidates}).dump());}
ReportAdmission::Control ReportAdmission::control(const SessionModel& m,const BindingState* replacement,const BackendNotice* candidate,const TraceReportContext* finalContext)const{
    auto c=finalContext?*finalContext:context_;c.model=&m;
    Json bindings=Json::array();std::map<std::string,std::vector<const BindingState*>> groups;
    const TraceFailure* error=candidate?std::get_if<TraceFailure>(candidate):nullptr;
    const Loss* loss=candidate?std::get_if<Loss>(candidate):nullptr;bool replaced=false;
    for(const auto& [id,b]:m.bindings()){
        const auto* value=replacement && replacement->registration.bindingId==id?replacement:&b;replaced|=value==replacement;
        bindings.push_back(bindingValue(*value,m,error));groups[findingKey(value->registration)].push_back(value);
    }
    if(replacement && !replaced){bindings.push_back(bindingValue(*replacement,m,error));groups[findingKey(replacement->registration)].push_back(replacement);}
    const auto selection=m.selectionProjection(candidate);
    auto trace=frame(c,std::move(bindings),Json::array(),Json::array(),&selection,loss,error);
    trace["loss"]["retainedEvents"]=0; // Its exact digit delta belongs to data_, like the omitted raw array.
    Control out;Json fs=Json::array();
    for(const auto& [key,bs]:groups){const auto old=findings_.find(key);const auto count=old==findings_.end()?0:old->second.refs;
        auto f=findingValue(prior_,c,trace,bs,count!=0,Json::array());
        out.findings.emplace(key,FindingBytes{count,encodedBytes(f.at("status"))});fs.push_back(std::move(f));}
    out.bytes=encodedBytes(sizingEnvelope(prior_,trace,std::move(fs)));return out;
}
ReportAdmission::Plan ReportAdmission::eventPlan(const SessionModel& m,const TraceEvent& e)const{
    utc(e.entry.observedAt);utc(e.receivedAt);Plan p;p.event=true;p.statusDebit=statusDebit_;
    p.aggregateKey=aggregateHeader(e.entry).aggregateId;p.findingKey=findingKey(m.bindings().at(e.entry.bindingId).registration);
    const auto old=aggregates_.find(p.aggregateKey);const bool fresh=old==aggregates_.end();
    if(!fresh && aggregateCanonicalKey(m.events().at(old->second.first).entry)!=aggregateCanonicalKey(e.entry))throw std::runtime_error("PROTOCOL_ERROR: aggregate hash collision");
    const auto& first=fresh?e.entry:m.events().at(old->second.first).entry;auto a=aggregateHeader(first);
    a.count=fresh?1:old->second.count+1;a.firstObservedAt=first.observedAt;a.lastObservedAt=e.entry.observedAt;
    a.coverageStatus=aggregateCoverage(m,first);a.evidenceId=idWidth();
    p.aggregate={fresh?m.events().size():old->second.first,m.events().size(),a.count,(fresh?0:old->second.refs)+encodedBytes(Json(e.entry.eventId)),encodedBytes(aggregateValue(a)),encodedBytes(evidenceValue(a,first))};
    const auto raw=encodedBytes(rawEventValue(e))+(m.events().empty()?0:1);
    std::int64_t delta=static_cast<std::int64_t>(raw+p.aggregate.header+p.aggregate.evidence+2*content(a.count,p.aggregate.refs));
    if(fresh){delta+=aggregates_.empty()?0:2;
        const auto f=findings_.at(p.findingKey);delta+=static_cast<std::int64_t>(encodedBytes(Json(idWidth()))+(f.refs?1:0));
        if(!f.refs){const auto status=encodedBytes(Json("observed"))-f.statusBytes;delta+=status;p.statusDebit+=status;}
    }else{const auto& x=old->second;delta-=static_cast<std::int64_t>(x.header+x.evidence+2*content(x.count,x.refs));}
    delta+=static_cast<std::int64_t>(encodedBytes(Json(m.events().size()+1)))-static_cast<std::int64_t>(encodedBytes(Json(m.events().size())));
    p.data=static_cast<std::uint64_t>(static_cast<std::int64_t>(data_)+delta);return p;
}
ReportAdmission::Decision ReportAdmission::previewEvent(const SessionModel& m,const TraceEvent& e)const{
    const auto p=eventPlan(m,e);const auto value=control_+p.data;return {charge(),value,static_cast<std::int64_t>(value)-static_cast<std::int64_t>(charge()),!blocked_ && fits(value)};
}
bool ReportAdmission::choose(Plan p){const auto value=(p.event?control_:p.control.bytes)+p.data;
    last_={charge(),value,static_cast<std::int64_t>(value)-static_cast<std::int64_t>(charge()),fits(value)};
    if(last_.accepted)pending_=std::move(p);return last_.accepted;
}
std::int64_t ReportAdmission::coverageDelta(const SessionModel& m,const BindingState* b,const BackendNotice* n)const{
    const auto selection=m.selectionProjection(n);const auto* loss=n?std::get_if<Loss>(n):nullptr;const auto* fail=n?std::get_if<TraceFailure>(n):nullptr;
    std::int64_t delta=0;
    for(const auto& [key,g]:aggregates_){const auto& e=m.events().at(g.first).entry;
        const auto a=aggregateCoverage(m,e);const auto z=aggregateCoverage(m,e,b,&selection,loss,fail);
        delta+=static_cast<std::int64_t>(encodedBytes(Json(z==AggregateCoverage::complete?"complete":z==AggregateCoverage::partial?"partial":"unknown")))-static_cast<std::int64_t>(encodedBytes(Json(a==AggregateCoverage::complete?"complete":a==AggregateCoverage::partial?"partial":"unknown")));
    }return delta;
}
void ReportAdmission::refreshCoverage(const SessionModel& m){
    // Header costs are updated from actual committed facts only; evidence has
    // no coverageStatus field and its SHA256 encoded width is unchanged.
    for(auto& [key,g]:aggregates_){const auto& first=m.events().at(g.first).entry;auto a=aggregateHeader(first);
        a.count=g.count;a.firstObservedAt=first.observedAt;
        a.lastObservedAt=m.events().at(g.last).entry.observedAt;
        a.coverageStatus=aggregateCoverage(m,first);a.evidenceId=idWidth();
        const auto header=encodedBytes(aggregateValue(a));data_=static_cast<std::uint64_t>(static_cast<std::int64_t>(data_)+static_cast<std::int64_t>(header)-static_cast<std::int64_t>(g.header));g.header=header;
    }
}
bool ReportAdmission::binding(const SessionModel& m,const BindingRegistration& b){if(blocked_)return false;
    BindingState state{b};state.terminal=b.resolution==Resolution::unresolved;Plan p;p.control=control(m,&state);p.data=data_-statusDebit_;return choose(std::move(p));}
ReportAdmission::Decision ReportAdmission::previewCoverage(const SessionModel& m,const Coverage& c)const{
    utc(c.window.activeFrom);if(c.window.activeUntil)utc(*c.window.activeUntil);
    auto b=m.bindings().at(c.bindingId);if(b.windows.empty())b.windows.push_back(c.window);else b.windows.back()=c.window;
    b.recording=!c.window.activeUntil;b.terminal=c.window.activeUntil.has_value();b.status=c.status;const BackendNotice n=c;
    const auto ctl=control(m,&b,&n);const auto value=static_cast<std::uint64_t>(static_cast<std::int64_t>(ctl.bytes+data_-statusDebit_)+coverageDelta(m,&b,&n));
    return {charge(),value,static_cast<std::int64_t>(value)-static_cast<std::int64_t>(charge()),fits(value)};
}
bool ReportAdmission::coverage(const SessionModel& m,const Coverage& c){
    if(blocked_ && !c.window.activeUntil)return false;
    if(c.status!=BindingStatus::active_window && c.status!=BindingStatus::partial)throw std::runtime_error("PROTOCOL_ERROR: coverage report status");
    utc(c.window.activeFrom);if(c.window.activeUntil)utc(*c.window.activeUntil);
    auto b=m.bindings().at(c.bindingId);if(b.windows.empty())b.windows.push_back(c.window);else b.windows.back()=c.window;
    b.recording=!c.window.activeUntil;b.terminal=c.window.activeUntil.has_value();b.status=c.status;const BackendNotice n=c;
    Plan p;p.control=control(m,&b,&n);p.data=static_cast<std::uint64_t>(static_cast<std::int64_t>(data_-statusDebit_)+coverageDelta(m,&b,&n));return choose(std::move(p));
}
bool ReportAdmission::event(const SessionModel& m,const TraceEvent& e){if(blocked_)return false;return choose(eventPlan(m,e));}
bool ReportAdmission::notice(const SessionModel& m,const BackendNotice& n){
    const auto* f=std::get_if<TraceFailure>(&n);if(f && f->message.size()>2048)throw std::runtime_error("PROTOCOL_ERROR: diagnostic message bound");
    Plan p;p.control=control(m,nullptr,&n);p.data=static_cast<std::uint64_t>(static_cast<std::int64_t>(data_-statusDebit_)+coverageDelta(m,nullptr,&n));return choose(std::move(p));
}
void ReportAdmission::committed(const SessionModel& m){
    if(pending_.event){const bool fresh=!aggregates_.contains(pending_.aggregateKey);aggregates_[pending_.aggregateKey]=pending_.aggregate;
        if(fresh){auto& f=findings_.at(pending_.findingKey);++f.refs;f.statusBytes=encodedBytes(Json("observed"));}
        data_=pending_.data;statusDebit_=pending_.statusDebit;
    }else{control_=pending_.control.bytes;findings_=std::move(pending_.control.findings);data_=pending_.data;statusDebit_=0;
        // Refresh scalar coverage widths; no raw/aggregate arrays are serialized.
        for(auto& [key,g]:aggregates_){const auto& first=m.events().at(g.first).entry;auto a=aggregateHeader(first);a.count=g.count;
            a.firstObservedAt=first.observedAt;a.lastObservedAt=m.events().at(g.last).entry.observedAt;
            a.coverageStatus=aggregateCoverage(m,first);a.evidenceId=idWidth();g.header=encodedBytes(aggregateValue(a));}
    }pending_=Plan{};
}
void ReportAdmission::reset(const SessionModel& m){
    pending_=Plan{};if(!m.events().empty())throw std::logic_error("Ready rollback cannot include recorded raw facts");
    aggregates_.clear();findings_.clear();data_=0;statusDebit_=0;const auto x=control(m);control_=x.bytes;findings_=x.findings;
    blocked_=std::any_of(m.diagnostics().begin(),m.diagnostics().end(),[](const auto& x){return x.code==FailureCode::trace_budget_exceeded;});
}
void ReportAdmission::changed(const SessionModel& m){
    pending_=Plan{};blocked_|=std::any_of(m.diagnostics().begin(),m.diagnostics().end(),[](const auto& x){return x.code==FailureCode::trace_budget_exceeded;});
    data_-=statusDebit_;statusDebit_=0;refreshCoverage(m);const auto x=control(m);control_=x.bytes;findings_=x.findings;
}
std::optional<std::uint64_t> ReportAdmission::refusedEvent(const EventEntry& e){
    const auto h=sha256(e.eventId);std::array<unsigned char,32> receipt{};
    for(std::size_t i=0;i<32;++i)receipt[i]=static_cast<unsigned char>(std::stoul(h.substr(i*2,2),nullptr,16));
    if(std::find(refused_.begin(),refused_.begin()+refusedCount_,receipt)!=refused_.begin()+refusedCount_)return {};
    if(refusedCount_==refused_.size())return {}; // Keep the proven lower bound; lossUnknown remains true.
    refused_[refusedCount_++]=receipt;return ++refusedPerProcess_[e.processId];
}
std::uint64_t ReportAdmission::reconcile(const Json& report)const{
    const auto actual=appendedBytes(report);if(actual>appendedLimit)throw std::runtime_error("Report admission final bound violated");return actual;
}
}
