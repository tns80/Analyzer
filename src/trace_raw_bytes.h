#pragma once
// Private canonical byte accounting for the approved TraceEvent fields.
// This does not add Report fields or implement a report/CLI mode.
#include "trace_backend.h"
#include <nlohmann/json.hpp>
namespace analyzer::trace {
inline nlohmann::json rawEventValue(const TraceEvent& trace) {
    using Json=nlohmann::json;const auto& e=trace.entry;
    const auto optional=[](const std::optional<std::string>& s){return s?Json(*s):Json(nullptr);};
    const auto caller=e.callerStatus==CallerStatus::matched?"matched":e.callerStatus==CallerStatus::failed?"failed":"unknown";
    const auto context=e.timezoneContext==TimezoneContext::system_default_requested?"system_default_requested":e.timezoneContext==TimezoneContext::explicit_argument?"explicit_argument":e.timezoneContext==TimezoneContext::not_applicable?"not_applicable":"unknown";
    return {{"eventId",e.eventId},{"sessionId",e.sessionId},{"observedAt",e.observedAt},{"receivedAt",trace.receivedAt},{"sequence",e.sequence},
        {"pid",e.pid},{"tid",e.tid},{"processId",e.processId},{"creationTimeTicks",e.creationTimeTicks},{"processPath",e.processPath},
        {"processEvidenceId",e.processEvidenceId},{"runtimeArchitecture",e.runtimeArchitecture==Architecture::x64?"x64":"x86"},{"bindingId",e.bindingId},
        {"api",optional(e.api)},{"apiCandidates",e.apiCandidates},{"apiModule",optional(e.apiModule)},
        {"implementationModule",optional(e.implementationModule)},{"implementationModulePath",optional(e.implementationModulePath)},
        {"callerAddress",optional(e.callerAddress)},{"callerModule",optional(e.callerModule)},{"callerModulePath",optional(e.callerModulePath)},
        {"callerRva",optional(e.callerRva)},{"callerGeneration",e.callerGeneration?Json(*e.callerGeneration):Json(nullptr)},
        {"callerStatus",caller},{"callerReason",optional(e.callerReason)},{"timezoneContext",context},
        {"eventKind","api_call_entry"},{"source","trace"},{"method","function_entry_interception"},{"count",1},{"registry",nullptr},
        {"reliability",{{"observation","direct_entry"},{"identity","verified"},{"caller",caller},{"count","exact_record"}}},
        {"provenance",{{"backendDescriptorId",e.provenance.backendDescriptorId},{"agentBuildHash",e.provenance.agentBuildHash},
            {"traceSpecVersion",e.provenance.traceSpecVersion},{"processEvidenceId",e.provenance.processEvidenceId},{"bindingId",e.provenance.bindingId}}}};
}
}
