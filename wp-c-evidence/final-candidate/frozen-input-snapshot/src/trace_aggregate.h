#pragma once
#include "trace_model.h"

namespace analyzer::trace {
enum class AggregateCoverage { complete, partial, unknown };
struct TraceAggregate {
    std::string aggregateId, sessionId, processId;
    std::uint32_t tid = 0;
    std::string bindingId;
    std::optional<std::string> api;
    std::vector<std::string> apiCandidates;
    std::optional<std::string> callerAddress, callerModulePath;
    std::optional<std::uint64_t> callerGeneration;
    CallerStatus callerStatus = CallerStatus::unknown;
    TimezoneContext timezoneContext = TimezoneContext::unknown;
    std::vector<std::string> eventIds;
    std::uint64_t count = 0;
    std::string countMeaning = "retained_entry_events";
    std::string firstObservedAt, lastObservedAt;
    AggregateCoverage coverageStatus = AggregateCoverage::unknown;
    std::string evidenceId;
    bool operator==(const TraceAggregate&) const = default;
};
// Derive exclusively from accepted raw events; never add counts from backend summaries.
// Output is sorted by aggregateId; references within each group are numeric sequence order.
std::vector<TraceAggregate> aggregateTrace(const SessionModel&);
// Same immutable recipe for N9 accounting; no extra aggregate truth/store.
std::string aggregateCanonicalKey(const EventEntry&);
AggregateCoverage aggregateCoverage(const SessionModel&,const EventEntry&,const BindingState* replacement=nullptr,
    const SelectionProjection* selection=nullptr,const Loss* extraLoss=nullptr,const TraceFailure* extraFailure=nullptr);
TraceAggregate aggregateHeader(const EventEntry&);
}
