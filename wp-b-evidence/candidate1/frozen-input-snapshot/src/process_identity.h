#pragma once
#include "core.h"
#include <memory>

namespace analyzer {
// Internal Observer lease, never part of ITraceBackend or the report contract.
// The same limited-query handle pins identity through preparation and cleanup.
struct ProcessIdentityLease {
    Handle handle;
    DWORD pid=0;
    std::uint64_t created=0;
    std::wstring path;
    std::string arch="unknown",id;
    DWORD archError=0;
};
struct ObservedIdentityLease {
    std::shared_ptr<const ProcessIdentityLease> identity;
    std::string processEvidenceId;
    unsigned cycle=0;
};
using IdentityLeases=std::vector<ObservedIdentityLease>;
// Throws the existing identity error; never reopens by PID or requests extra rights.
void verifyIdentityLease(const ProcessIdentityLease&);
}
