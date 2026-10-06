#pragma once
// Internal canonical field projections shared by final output and byte accounting.
#include "trace_report.h"
#include <streambuf>
#include <ostream>
namespace analyzer::trace::reportprojection {
inline constexpr std::uint64_t appendedLimit=50331648,terminalReserve=32768,normalCeiling=50298880;
class ByteSink final:public std::streambuf {
public:std::uint64_t bytes=0;
protected:
    std::streamsize xsputn(const char*,std::streamsize n)override{bytes+=static_cast<std::uint64_t>(n);return n;}
    int_type overflow(int_type c)override{if(!traits_type::eq_int_type(c,traits_type::eof()))++bytes;return traits_type::not_eof(c);}
};
inline std::uint64_t encodedBytes(const Json& value){ByteSink sink;std::ostream out(&sink);out<<value;if(!out)throw std::runtime_error("JSON byte counter failed");return sink.bytes;}
Json diagnosticValue(const TraceFailure&);
Json bindingValue(const BindingState&,const SessionModel&,const TraceFailure* extra=nullptr);
Json aggregateValue(const TraceAggregate&);
Json evidenceValue(const TraceAggregate&,const EventEntry&);
Json lossValue(const SessionModel*,const Loss* extra=nullptr,const TraceFailure* failure=nullptr,std::size_t eventDelta=0);
Json frame(const TraceReportContext&,Json bindings,Json events,Json aggregates,
    const SelectionProjection* selection=nullptr,const Loss* extraLoss=nullptr,const TraceFailure* failure=nullptr,std::size_t eventDelta=0);
Json findingValue(const Json& prior,const TraceReportContext&,const Json& trace,
    const std::vector<const BindingState*>&,bool entries,Json evidenceIds);
Json scopes(const Json& prior,const Json& trace);
std::uint64_t traceEvidenceArrayBytes(const Json& report);
std::uint64_t additionsBytes(const Json& trace,const Json& findings,const Json& scopes,
    std::uint64_t evidenceArrayBytes,std::uint64_t diagnosticArrayBytes,const Json& analysis);
std::uint64_t appendedBytes(const Json& report);
}
