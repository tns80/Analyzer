#pragma once
#include "trace_identity.h"
namespace analyzer::trace {
struct FrozenSelection {
    unsigned observerCycle=0;
    std::string frozenAt;
    std::vector<TargetIdentity> candidates, attemptQueue;
    IdentityLeases leases;
};
// Internal only. C comes from the Observer snapshot, never from backend notices/results.
FrozenSelection freezeTraceSelection(const Result&, const IdentityLeases&, Scope);
std::vector<TargetIdentity> frozenAttemptQueue(const std::string& root, std::vector<TargetIdentity> candidates);
}
