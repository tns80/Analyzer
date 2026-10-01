#pragma once
#include "trace_model.h"
#include "trace_host_deadlines.h"

namespace analyzer::trace {
// An actual host transport/driver failure, not a synthesized backend notice.
// Record it before requestStop so the first exclusion cause is preserved.
inline std::optional<TraceFailure> retainDriverFailure(SessionModel& model,const std::string& message,const std::string& receivedAt) {
    if(model.lifecycle()==Lifecycle::closed)return {};
    const std::string code=workerclient::driverFailureCode(message);
    const auto reason=code=="TRACE_TIMEOUT"?FailureCode::trace_timeout:
        code=="CLEANUP_UNCONFIRMED"?FailureCode::cleanup_unconfirmed:
        code=="IPC_ERROR"?FailureCode::ipc_error:
        code=="PROTOCOL_ERROR"?FailureCode::protocol_error:FailureCode::backend_unavailable;
    return model.accept(TraceFailure{reason,reason==FailureCode::cleanup_unconfirmed?Stage::stop:Stage::transport,{},{},{},message},receivedAt);
}
}
