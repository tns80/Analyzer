#pragma once
#include "trace_selection.h"
#include "trace_aggregate.h"
#include "trace_report_validation.h"
namespace analyzer::trace {
// Read-only references to the existing model/selection plus actual host epochs.
// No secondary registration, identity, event, caller or lifecycle state machine.
struct TraceReportContext {
    const SessionModel* model=nullptr;
    const SessionRequest* request=nullptr;
    const BackendDescriptor* backend=nullptr;
    const FrozenSelection* frozen=nullptr;
    Scope scope=Scope::root;
    Limits limits;
    bool selectionIncomplete=false; // Actual retained Observer cycle completion.
    CleanupResult cleanup;
    std::optional<std::string> startedAt,completedAt,recordingStartedAt,recordingEndedAt;
    std::vector<TraceFailure> failures;
};
Json traceReportValue(const TraceReportContext&);
Result finalizeTraceReport(Result,const TraceReportContext&);
// Compact JSON plus newline, identical to dump()+newline without growth copies.
std::string serializeTraceReport(const Json&);
void validateTraceReport(const Json&,const Json* preservedPrior=nullptr,
    const TraceReportContext* actual=nullptr,const std::vector<TargetIdentity>* expectedC=nullptr);
}
