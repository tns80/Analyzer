#include "trace_cli.h"
#include "capability_report.h"
#include <chrono>
#include <set>

namespace analyzer::trace {
#ifdef ANALYZER_TESTING
testing::PublicFactDriver& testing::publicFactDriver(){static PublicFactDriver driver;return driver;}
testing::CleanupObserver& testing::cleanupObserver(){static CleanupObserver observer;return observer;}
#endif
namespace {
[[noreturn]] void argument(const char* message){throw Error(2,"ARGUMENT","cli",message);}
std::uint32_t number(const std::wstring& value){std::uint64_t n=0;if(value.empty())argument("Missing number");for(auto c:value){if(c<L'0' || c>L'9' || n>429496729)argument("Expected bounded decimal number");n=n*10+(c-L'0');}if(!n || n>UINT32_MAX)argument("Number must be positive uint32");return static_cast<std::uint32_t>(n);}

}
TraceOptions parseTraceOptions(const std::vector<std::wstring>& args){TraceOptions out;out.observation.cycles=1;out.observation.intervalMs=0;std::set<std::wstring> seen;
    for(std::size_t i=0;i<args.size();++i){const auto& key=args[i];if(!seen.insert(key).second)argument("Duplicate option");
        if(key==L"--json"){out.json=true;continue;}if(key==L"--verbose"){out.verbose=true;continue;}
        if(key!=L"--pid" && key!=L"--exe" && key!=L"--baseline" && key!=L"--scope" && key!=L"--duration-ms" && key!=L"--max-events" && key!=L"--output")argument("Unknown or unsupported trace option");
        if(++i>=args.size() || args[i].empty() || args[i].starts_with(L"--"))argument("Missing option value");const auto& value=args[i];
        if(key==L"--pid")out.observation.pid=number(value);else if(key==L"--exe")out.observation.exe=value;else if(key==L"--baseline")out.observation.baseline=value;else if(key==L"--output")out.output=value;
        else if(key==L"--scope"){if(value==L"root")out.scope=Scope::root;else if(value==L"existing-tree")out.scope=Scope::existing_tree;else argument("Unsupported scope");}
        else if(key==L"--duration-ms"){out.limits.durationMs=number(value);if(out.limits.durationMs>30000)argument("Duration exceeds 30000ms");}
        else{out.limits.maxEvents=number(value);if(out.limits.maxEvents>20000)argument("Event limit exceeds 20000");}
    }
    if(!out.observation.pid && out.observation.exe.empty() && out.observation.baseline.empty())argument("Trace requires an existing target selector");
    if(!out.observation.exe.empty() && !out.observation.baseline.empty())argument("EXE and baseline are mutually exclusive");return out;
}
Result trace(const TraceOptions& options,std::function<bool()> cancelled,std::function<void(const std::string&)> ready){
    // Fixed release policy. No native asset lookup, lease freeze, session,
    // GroupHost, worker, callbacks or attachment exists on this public path.
    (void)cancelled;(void)ready;
    const auto begin=std::chrono::steady_clock::now();
    auto result=capability::disabledTrace(observe(options.observation),options.observation,options.scope,options.limits);
    result.report["analysis"]["durationMs"]=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-begin).count();
    capability::validateReport(result.report);return result;
}
}
