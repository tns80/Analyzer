#include "m1_run.h"
#include <set>
namespace analyzer::m1 {
std::wstring quoteArgument(const std::wstring& s){
 std::wstring out=L"\"";unsigned slashes=0;
 for(wchar_t c:s){if(c==L'\\'){++slashes;continue;}if(c==L'"')out.append(slashes*2+1,L'\\');else out.append(slashes,L'\\');slashes=0;out+=c;}
 out.append(slashes*2,L'\\');return out+L"\"";
}
Options parseOptions(const std::vector<std::wstring>& args){
 Options o;std::set<std::wstring>seen;bool tail=false;
 for(std::size_t i=0;i<args.size();++i){const auto& a=args[i];if(tail){o.arguments.push_back(a);continue;}if(a==L"--"){tail=true;continue;}
  if(!seen.insert(a).second)throw Error(2,"ARGUMENT","cli","Duplicate run option");
  if(a==L"--end-target")o.endTarget=true;
  else if(a==L"--json"){o.json=true;o.format="json";}
  else if(a==L"--verbose")o.verbose=true;
  else if(a==L"--capture-from-startup")o.captureFromStartup=true;
  else if(a==L"--interactive")o.interactive=true;
  else if(a==L"--trace-registry")o.traceRegistry=true;
  else if(a==L"--propagate-children")o.propagateChildren=true;
  else if(a==L"--propagate-cross-arch"){o.propagateCrossArch=true;o.propagateChildren=true;}
  else if(a==L"--extended-runtime-apis")o.extendedRuntimeApis=true;
  else if(a==L"--exe"||a==L"--output"||a==L"--duration-ms"||a==L"--max-events"||a==L"--format"){
   if(++i==args.size()||args[i].empty()||args[i].starts_with(L"--"))throw Error(2,"ARGUMENT","cli","Missing run option value");
   if(a==L"--exe")o.exe=args[i];else if(a==L"--output")o.output=args[i];
   else if(a==L"--format"){
    const auto f=lower(utf8(args[i]));
    if(f!="json"&&f!="summary"&&f!="markdown"&&f!="html")throw Error(2,"ARGUMENT","cli","Expected --format json|summary|markdown|html");
    o.format=f;if(f=="json")o.json=true;
   }else{unsigned n=0;for(wchar_t c:args[i]){if(c<L'0'||c>L'9'||n>1000000)throw Error(2,"ARGUMENT","cli","Invalid bounded number");n=n*10+unsigned(c-L'0');}
    if(a==L"--duration-ms"){o.durationMs=n;o.durationSpecified=true;}
    else{if(!n||n>1024)throw Error(2,"ARGUMENT","cli","Max events 1..1024 required");o.maxEvents=n;}
   }
  }else throw Error(2,"ARGUMENT","cli","Unknown run option");
 }
 if(o.interactive&&!o.durationSpecified)o.durationMs=60000;
 if(o.interactive){if(o.durationMs<1000||o.durationMs>300000)throw Error(2,"ARGUMENT","cli","Interactive duration 1000..300000 required");}
 else{if(o.durationMs<100||o.durationMs>10000)throw Error(2,"ARGUMENT","cli","Duration 100..10000 required");}
 if(!o.endTarget||o.exe.empty())throw Error(2,"ARGUMENT","cli","run requires --exe and explicit --end-target");
 const auto& e=o.exe;if(!(e.size()>=3&&e[1]==L':'&&(e[2]==L'\\'||e[2]==L'/'))&&!e.starts_with(L"\\\\?\\"))throw Error(2,"ARGUMENT","cli","Absolute local EXE path required");
 std::size_t n=o.exe.size()+3;for(auto& a:o.arguments)n+=a.size()*2+3;if(n>=32767)throw Error(2,"ARGUMENT","cli","Command line exceeds bound");
 return o;
}
}
