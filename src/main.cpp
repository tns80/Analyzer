#include "runtime.h"
#include "trace_cli.h"
#include <atomic>
#include <iostream>
#include <fcntl.h>
#include <io.h>
namespace {
std::atomic<bool> cancelled=false;
BOOL WINAPI cancellation(DWORD code){if(code==CTRL_C_EVENT || code==CTRL_BREAK_EVENT){cancelled.store(true);return TRUE;}return FALSE;}
struct CancellationScope {CancellationScope(){cancelled=false;if(!SetConsoleCtrlHandler(cancellation,TRUE))throw analyzer::Error(5,"INTERNAL_ERROR","trace","Cannot register cancellation handler",GetLastError());}~CancellationScope(){SetConsoleCtrlHandler(cancellation,FALSE);}};
bool emit(DWORD stream,const std::string& text){
 HANDLE h=GetStdHandle(stream);DWORD mode=0;
 if(GetConsoleMode(h,&mode)){
  auto w=analyzer::wide(text);size_t offset=0;
  while(offset<w.size()){DWORD n=0;auto count=static_cast<DWORD>(std::min<size_t>(16384,w.size()-offset));if(!WriteConsoleW(h,w.data()+offset,count,&n,nullptr)||!n)return false;offset+=n;}
 }else{
  size_t offset=0;while(offset<text.size()){DWORD n=0;auto count=static_cast<DWORD>(std::min<size_t>(1024*1024,text.size()-offset));if(!WriteFile(h,text.data()+offset,count,&n,nullptr)||!n)return false;offset+=n;}
 }
 return true;
}
}
int wmain(int argc,wchar_t** argv){
 using namespace analyzer;
 if(argc==2&&std::wstring(argv[1])==L"--help"){
  emit(STD_OUTPUT_HANDLE,"analyzer analyze <local.exe> [--json] [--output <new.json>] [--verbose]\n"
   "analyzer observe (--pid N | --exe <local.exe> | --baseline <v0.1.json>) [--pid N] [--cycles 1..20] [--interval-ms 0..1000] [--json] [--output <new.json>] [--verbose]\n"
   "analyzer trace (--pid N | --exe <local.exe> | --baseline <v0.1.json>) [--pid N] [--scope root|existing-tree] [--duration-ms 1..30000] [--max-events 1..20000] [--json] [--output <new.json>] [--verbose]\n"
   "Static-only analyze; read-only Tool Help observe; fixed tz-core-1 instrumented trace of existing targets.\n"
   "Trace defaults: duration 5000ms, max-events 20000, scope root. No target launch or timezone changes.\n"
   "Multiple exact-path instances require PID. Output never overwrites existing files.\n");return 0;
 }
 if(argc==2&&std::wstring(argv[1])==L"--version"){emit(STD_OUTPUT_HANDLE,"Analyzer 0.3.0 / schema 1 revisions 3 (analyze/observe), 4 (trace) / rules 0.1-r2\n");return 0;}
 if(argc>=2 && std::wstring(argv[1])==L"trace") {
  try {const auto options=trace::parseTraceOptions({argv+2,argv+argc});CancellationScope handler;
   auto out=trace::trace(options,[]{return cancelled.load();},[&](const std::string& session){if(options.verbose)emit(STD_ERROR_HANDLE,"trace-ready "+session+"\n");});
   const auto serialized=out.report.dump()+"\n";if(!options.output.empty())exportReport(options.output,out.report,serialized);
   if(options.verbose || out.exitCode)emit(STD_ERROR_HANDLE,out.report.at("diagnostics").dump()+"\n");
   const auto display="Instrumented trace: "+out.report.at("trace").at("status").dump()+"\nFindings: "+out.report.at("traceFindings").dump(2)+"\nLimitations: "+out.report.at("limitations").dump()+"\n";
   if(!emit(STD_OUTPUT_HANDLE,options.json?serialized:display))return 6;return out.exitCode;
  }catch(const Error& e){emit(STD_ERROR_HANDLE,Json({{"code",e.code},{"message",e.what()},{"nativeError",e.native}}).dump()+"\n");return e.exitCode;}
   catch(const std::exception& e){emit(STD_ERROR_HANDLE,Json({{"code","INTERNAL_ERROR"},{"message",e.what()}}).dump()+"\n");return 5;}
 }
 if(argc<3||(std::wstring(argv[1])!=L"analyze"&&std::wstring(argv[1])!=L"observe")){emit(STD_ERROR_HANDLE,"Expected analyze or observe; see --help\n");return 2;}
 bool runtime=std::wstring(argv[1])==L"observe",json=false,verbose=false;std::wstring output;ObserveOptions opts;std::vector<std::wstring> seen;
 try{
  for(int i=runtime?2:3;i<argc;++i){
   std::wstring arg=argv[i];if(std::find(seen.begin(),seen.end(),arg)!=seen.end())throw Error(2,"ARGUMENT","cli","Duplicate argument");seen.push_back(arg);
   if(arg==L"--json")json=true;else if(arg==L"--verbose")verbose=true;
   else if(arg==L"--output"||(runtime&&(arg==L"--pid"||arg==L"--exe"||arg==L"--baseline"||arg==L"--cycles"||arg==L"--interval-ms"))){
    if(++i>=argc||!argv[i][0]||std::wstring(argv[i]).rfind(L"--",0)==0)throw Error(2,"ARGUMENT","cli","Missing option value");std::wstring value=argv[i];
    if(arg==L"--output")output=value;else if(arg==L"--exe")opts.exe=value;else if(arg==L"--baseline")opts.baseline=value;
    else{uint64_t number=0;for(auto c:value){if(c<L'0'||c>L'9'||number>429496729ULL)throw Error(2,"ARGUMENT","cli","Expected bounded decimal number");number=number*10+unsigned(c-L'0');}if(number>MAXDWORD)throw Error(2,"ARGUMENT","cli","Number out of range");
     if(arg==L"--pid"){if(!number)throw Error(2,"ARGUMENT","cli","PID must be positive");opts.pid=static_cast<DWORD>(number);}else if(arg==L"--cycles")opts.cycles=static_cast<unsigned>(number);else opts.intervalMs=static_cast<unsigned>(number);
    }
   }else throw Error(2,"ARGUMENT","cli","Unknown option; see --help");
  }
  auto out=runtime?observe(opts):analyze(argv[2]);auto serialized=out.report.dump()+"\n";
  if((runtime||!out.exitCode)&&!output.empty())exportReport(output,out.report,serialized);
  if(verbose||out.exitCode)emit(STD_ERROR_HANDLE,out.report["diagnostics"].dump()+"\n");
  std::string display;
  if(runtime){auto& rt=out.report["runtimeObservation"];display="Runtime observation: "+rt["status"].dump()+"\n"+rt.dump(2)+"\nDiagnostics: "+out.report["diagnostics"].dump()+"\n";}else display=summary(out.report);
  if(!emit(STD_OUTPUT_HANDLE,json?serialized:display))return 6;return out.exitCode;
 }catch(const Error&e){emit(STD_ERROR_HANDLE,Json({{"code",e.code},{"message",e.what()},{"nativeError",e.native}}).dump()+"\n");return e.exitCode;}
 catch(const std::exception&e){emit(STD_ERROR_HANDLE,Json({{"code","INTERNAL_ERROR"},{"message",e.what()}}).dump()+"\n");return 5;}
}
