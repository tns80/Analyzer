#pragma once
#include "trace_model.h"
#include "trace_host_deadlines.h"
#include <set>

namespace analyzer::trace {
// An actual host transport/driver failure, not a synthesized backend notice.
// Record it before requestStop so the first exclusion cause is preserved.
inline std::optional<TraceFailure> retainDriverFailure(SessionModel& model,const std::string& message,const std::string& receivedAt) {
    if(model.lifecycle()==Lifecycle::closed)return {};
    const std::string code=workerclient::driverFailureCode(message);
    const auto reason=code=="TRACE_TIMEOUT"?FailureCode::trace_timeout:
        code=="CLEANUP_UNCONFIRMED"?FailureCode::cleanup_unconfirmed:
        code=="IPC_ERROR"?FailureCode::ipc_error:
        code=="PROTOCOL_ERROR"?FailureCode::protocol_error:
        code=="TRACE_BUDGET_EXCEEDED"?FailureCode::trace_budget_exceeded:
        code=="BACKEND_POLICY_REJECTED"?FailureCode::backend_policy_rejected:FailureCode::backend_unavailable;
    if(reason==FailureCode::ipc_error || reason==FailureCode::protocol_error || reason==FailureCode::trace_budget_exceeded) {
        // Actual loss of transport cannot supply an exact dropped-event count.
        // Scope it to accepted active windows; never create an event/registration.
        std::set<std::string> affected;
        for(const auto& [id,b]:model.bindings())if(!b.terminal &&
            (b.recording || (model.lifecycle()==Lifecycle::recording && b.registration.resolution!=Resolution::unresolved)))affected.insert(b.registration.processId);
        for(const auto& id:affected)if(auto error=model.accept(Loss{id,std::nullopt,true,0,{reason}},receivedAt))return error;
    }
    return model.accept(TraceFailure{reason,reason==FailureCode::cleanup_unconfirmed?Stage::stop:reason==FailureCode::trace_budget_exceeded?Stage::collect:Stage::transport,{},{},{},message},receivedAt);
}
}
