#pragma once
#include "trace_report.h"
#include <functional>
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
}
