#pragma once
#include "runtime.h"
#include "trace_backend.h"

namespace analyzer::trace {
// Internal bridge only: the report and leases must come from the same live Observer call.
// Neither historical JSON nor a PID can supply a replacement lease.
ObservedIdentityLease currentTraceRoot(const Result&, const IdentityLeases&);
TargetIdentity traceTargetFromObservation(const Json&, const ObservedIdentityLease&);
}
