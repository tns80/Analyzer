#pragma once
#include "runtime.h"
#include "trace_backend.h"

namespace analyzer::capability {
// Fixed report projection only; no provider registry or acquisition scheduler.
struct Request {
    enum class Mode { analyze, observe, trace } mode=Mode::analyze;
    bool staticRequested=true;
    bool baselineRequested=false;
};
inline constexpr const char* nativeDisabledReason="NATIVE_TRACE_DISABLED_FOR_RELEASE";
bool reliableBasis(const Json&);
void projectReport(Result&,const Request&);
Result disabledTrace(Result,const ObserveOptions&,trace::Scope,const trace::Limits&);
void validateReport(const Json&);
// Shared closed representation check; fact ownership is checked by validateReport.
void validateCapabilityResultsShape(const Json&);
struct TraceCharge {std::uint64_t normalBytes=0,terminalBytes=0;};
TraceCharge traceCharge(const Json&);
bool traceChargeFits(const TraceCharge&);
std::uint64_t traceAdditionsBytes(const Json&);
bool traceAdditionsFit(std::uint64_t);
#ifdef ANALYZER_TESTING
enum class CommonFault { none, producer, validator, relation };
void testCommonFault(CommonFault);
#endif
}
