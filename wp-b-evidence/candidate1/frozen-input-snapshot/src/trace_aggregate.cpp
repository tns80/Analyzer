#include "trace_aggregate.h"
#include "core.h"
#include <algorithm>

namespace analyzer::trace {
namespace {
template<class T> Json nullable(const std::optional<T>& value) { return value ? Json(*value) : Json(nullptr); }
const char* callerName(CallerStatus s) {
    switch (s) {
    case CallerStatus::matched: return "matched";
    case CallerStatus::unknown: return "unknown";
    case CallerStatus::failed: return "failed";
    }
    throw std::invalid_argument("Invalid caller status");
}
const char* contextName(TimezoneContext c) {
    switch (c) {
    case TimezoneContext::system_default_requested: return "system_default_requested";
    case TimezoneContext::explicit_argument: return "explicit_argument";
    case TimezoneContext::not_applicable: return "not_applicable";
    case TimezoneContext::unknown: return "unknown";
    }
    throw std::invalid_argument("Invalid timezone context");
}
}
std::string aggregateCanonicalKey(const EventEntry& e) {
    return Json::array({e.sessionId,e.processId,e.tid,e.bindingId,nullable(e.api),e.apiCandidates,
        nullable(e.callerAddress),nullable(e.callerModulePath),nullable(e.callerGeneration),
        callerName(e.callerStatus),contextName(e.timezoneContext)}).dump();
}
AggregateCoverage aggregateCoverage(const SessionModel& m,const EventEntry& e,const BindingState* replacement,
    const SelectionProjection* selection,const Loss* extraLoss,const TraceFailure* extraFailure) {
    const auto& b=replacement && replacement->registration.bindingId==e.bindingId?*replacement:m.bindings().at(e.bindingId);
    if (b.windows.empty()) return AggregateCoverage::unknown;
    if (!b.terminal || b.status!=BindingStatus::active_window ||
        std::any_of(b.windows.begin(),b.windows.end(),[](const auto& w){return !w.complete || !w.activeUntil;}))
        return AggregateCoverage::partial;
    for (const auto& loss:m.losses()) if (loss.processId==e.processId &&
        (loss.lossUnknown || loss.droppedKnown.value_or(0))) return AggregateCoverage::partial;
    if(extraLoss && extraLoss->processId==e.processId && (extraLoss->lossUnknown || extraLoss->droppedKnown.value_or(0)))return AggregateCoverage::partial;
    for (const auto& target:(selection?selection->targets:m.targets())) if (target.identity.processId==e.processId && !target.reasonCodes.empty())
        return AggregateCoverage::partial;
    for (const auto& failure:m.diagnostics()) if (!failure.processId || *failure.processId==e.processId)
        return AggregateCoverage::partial;
    if(extraFailure && (!extraFailure->processId || *extraFailure->processId==e.processId))return AggregateCoverage::partial;
    return AggregateCoverage::complete;
}
namespace {
std::string evidenceId(const TraceAggregate& a,const EventEntry& e) {
    const Json evidence={
        {"source","trace"},{"kind","api_entry_observed"},{"method","function_entry_interception"},
        {"subject",{{"processId",a.processId},{"pid",e.pid},{"tid",a.tid},{"bindingId",a.bindingId}}},
        {"observation",{{"sessionId",a.sessionId},{"firstObservedAt",a.firstObservedAt},{"lastObservedAt",a.lastObservedAt}}},
        {"value",{{"aggregateId",a.aggregateId},{"eventIds",a.eventIds},{"count",a.count},{"api",nullable(a.api)},
            {"apiCandidates",a.apiCandidates},{"timezoneContext",contextName(a.timezoneContext)},{"callerStatus",callerName(a.callerStatus)}}},
        {"meaning","api_entry_observed_in_window"},
        {"provenance",{{"backendDescriptorId",e.provenance.backendDescriptorId},{"processEvidenceId",e.processEvidenceId}}}};
    return "t:"+sha256(evidence.dump());
}
}
TraceAggregate aggregateHeader(const EventEntry& e) {
    TraceAggregate a;a.aggregateId="ta:"+sha256(aggregateCanonicalKey(e));a.sessionId=e.sessionId;a.processId=e.processId;a.tid=e.tid;
    a.bindingId=e.bindingId;a.api=e.api;a.apiCandidates=e.apiCandidates;a.callerAddress=e.callerAddress;
    a.callerModulePath=e.callerModulePath;a.callerGeneration=e.callerGeneration;a.callerStatus=e.callerStatus;a.timezoneContext=e.timezoneContext;return a;
}
std::vector<TraceAggregate> aggregateTrace(const SessionModel& model) {
    std::map<std::string,std::vector<const EventEntry*>> groups;
    for (const auto& event:model.events()) groups[aggregateCanonicalKey(event.entry)].push_back(&event.entry);
    std::vector<TraceAggregate> result;
    for (auto& [canonical,events]:groups) {
        std::sort(events.begin(),events.end(),[](const auto* a,const auto* b) {
            // SessionModel has already required canonical unsigned decimal sequences.
            return a->sequence.size()!=b->sequence.size()?a->sequence.size()<b->sequence.size():a->sequence<b->sequence;
        });
        const auto& e=*events.front();
        TraceAggregate a=aggregateHeader(e);
        for (const auto* event:events) a.eventIds.push_back(event->eventId);
        a.count=a.eventIds.size();a.firstObservedAt=e.observedAt;a.lastObservedAt=events.back()->observedAt;
        a.coverageStatus=aggregateCoverage(model,e);a.evidenceId=evidenceId(a,e);result.push_back(std::move(a));
    }
    std::sort(result.begin(),result.end(),[](const auto& a,const auto& b){return a.aggregateId<b.aggregateId;});
    return result;
}
}
