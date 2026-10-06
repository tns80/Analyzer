#pragma once
#include "trace_report.h"
#include <functional>
#ifdef ANALYZER_TESTING
#include "trace_host_deadlines.h"
#endif
namespace analyzer::trace {
struct TraceOptions {
    ObserveOptions observation;
    Scope scope=Scope::root;
    Limits limits;
    bool json=false,verbose=false;
    std::wstring output;
};
TraceOptions parseTraceOptions(const std::vector<std::wstring>&);
Result trace(const TraceOptions&,std::function<bool()> cancelled={},
             std::function<void(const std::string&)> ready={});
#ifdef ANALYZER_TESTING
namespace testing {
// Test executable only: real parse/Observer/lease/freeze, then owned facts.
// Never a public backend option or a claim of native lifecycle substitution.
using PublicFactDriver=std::function<Result(Result,const FrozenSelection&,const TraceOptions&)>;
PublicFactDriver& publicFactDriver();
using CleanupObserver=std::function<void(const workerclient::TraceHostDeadlines&,const workerclient::CleanupTiming&)>;
CleanupObserver& cleanupObserver(); // After backend return; never a public flag.
}
#endif
}
