#pragma once
// Internal N8 fail-open status policy for the later N9 trace command. This does
// not serialize trace, change schema, reapply rules, or alter analyze/observe.
#include "core.h"
#include "trace_model.h"
namespace analyzer::trace {
inline std::string traceFailureAnalysisStatus(const Json& prior) {
    bool hasFacts=false;
    // The caller supplies an already generated/validated core Observer report,
    // never untrusted input JSON or a fabricated backend identity.
    for(const auto& e:prior.at("evidence")) {
        if(e.value("source","")=="static" ||
           (e.value("source","")=="runtime" && e.value("kind","")=="process_presence")) {
            hasFacts=true;break;
        }
    }
    return hasFacts?"partial":"failed";
}
inline void applyTraceFailureStatus(Result& prior,SessionStatus traceStatus) {
    if(traceStatus!=SessionStatus::failed && traceStatus!=SessionStatus::partial)return;
    prior.report.at("analysis")["status"]=traceFailureAnalysisStatus(prior.report);
}
inline void applyFinalTraceStatus(Result& prior,const SessionModel& session) {
    if(session.lifecycle()!=Lifecycle::closed)
        throw std::logic_error("Trace status cannot finalize before the existing session closes");
    applyTraceFailureStatus(prior,session.status());
}
inline TraceFailure finishTracePreflightFailure(Result& prior,const Error& cause) {
    std::optional<FailureCode> code;
    if(cause.code=="NOT_OBSERVED")code=FailureCode::not_observed;
    else if(cause.code=="ARCHITECTURE_UNSUPPORTED")code=FailureCode::architecture_unsupported;
    else if(cause.code=="TARGET_IDENTITY_MISMATCH")code=FailureCode::target_identity_mismatch;
    else if(cause.code=="IDENTITY_UNVERIFIED")code=FailureCode::identity_unverified;
    if(!code)
        throw std::logic_error("Non-identity error cannot be finalized as preflight failure");
    applyTraceFailureStatus(prior,SessionStatus::failed);
    // No fake SessionModel/identity/binding/event for a failed identity preflight.
    return {*code,Stage::identity,{},{},cause.native?std::optional<std::uint32_t>(cause.native):std::nullopt,cause.what()};
}
}
