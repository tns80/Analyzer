#include "runtime.h"
#include "trace_cli.h"
#include "capability_report.h"
#include "rev10_contract.h"
#include "report_export.h"
#include "report_diff.h"
#include "m1_run.h"
#include <atomic>
#include <fstream>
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
analyzer::Json loadReportFile(const std::wstring& requested){
 using namespace analyzer;
 const auto path=localPath(requested);auto held=protectPath(path);
 Handle h(CreateFileW(extended(path).c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 if(h.h==INVALID_HANDLE_VALUE)throw Error(3,"REPORT_OPEN","diff","Cannot open report file",GetLastError());
 LARGE_INTEGER size{};if(!GetFileSizeEx(h.h,&size)||size.QuadPart<=0||size.QuadPart>32*1024*1024)throw Error(3,"REPORT_INVALID","diff","Report exceeds bounds");
 std::string bytes(static_cast<size_t>(size.QuadPart),'\0');DWORD got=0;
 if(!ReadFile(h.h,bytes.data(),static_cast<DWORD>(bytes.size()),&got,nullptr)||got!=bytes.size())throw Error(3,"REPORT_INVALID","diff","Cannot read report file");
 auto r=Json::parse(bytes,[](int depth,Json::parse_event_t,Json&){if(depth>64)throw Error(3,"REPORT_INVALID","diff","Report nesting exceeds 64");return true;});
 rev10::validateAnyReport(r);
 return r;
}
}
int wmain(int argc,wchar_t** argv){
 using namespace analyzer;
 if(argc==2&&std::wstring(argv[1])==L"--help"){
  emit(STD_OUTPUT_HANDLE,"analyzer analyze <local.exe> [--json] [--format json|summary|markdown|html] [--output <new.file>] [--verbose]\n"
   "analyzer observe (--pid N | --exe <local.exe> | --baseline <report.json>) [--pid N] [--cycles 1..20] [--interval-ms 0..1000] [--json] [--format json|summary|markdown|html] [--output <new.file>] [--verbose]\n"
   "analyzer run --exe <absolute-x64-or-x86.exe> --end-target [--capture-from-startup] [--trace-registry] [--propagate-children] [--propagate-cross-arch] [--extended-runtime-apis] [--interactive] [--duration-ms 100..10000|1000..300000] [--max-events 1..1024] [--json] [--format json|summary|markdown|html] [--output <new.file>] [--verbose] [-- <target args>]\n"
   "analyzer diff <before.json> <after.json> [--json] [--format json|markdown] [--output <new.file>]\n"
   "analyzer trace (--pid N | --exe <local.exe> | --baseline <report.json>) [--pid N] [--scope root|existing-tree] [--duration-ms 1..30000] [--max-events 1..20000] [--json] [--output <new.json>] [--verbose]\n"
   "Analyzer 1.1.0: Windows x64/x86 timezone evidence analyzer & adapter recommender.\n"
   "Output never overwrites existing files.\n");return 0;
 }
 if(argc==2&&std::wstring(argv[1])==L"--version"){emit(STD_OUTPUT_HANDLE,"Analyzer 1.1.0 / schema 1 revision 10 / rules 1.1-r1 / x64+x86 Detours API + whitelisted registry + adapter recommendations\n");return 0;}
 if(argc>=2&&std::wstring(argv[1])==L"diff"){
  try{
   if(argc<4)throw Error(2,"ARGUMENT","cli","diff requires <before.json> <after.json>");
   std::string fmt="markdown";std::wstring output;std::vector<std::wstring> seen;
   for(int i=4;i<argc;++i){
    std::wstring arg=argv[i];if(std::find(seen.begin(),seen.end(),arg)!=seen.end())throw Error(2,"ARGUMENT","cli","Duplicate diff option");seen.push_back(arg);
    if(arg==L"--json")fmt="json";
    else if(arg==L"--format"||arg==L"--output"){
     if(++i>=argc||!argv[i][0]||std::wstring(argv[i]).rfind(L"--",0)==0)throw Error(2,"ARGUMENT","cli","Missing diff option value");
     if(arg==L"--output")output=argv[i];
     else{fmt=lower(utf8(argv[i]));if(fmt!="json"&&fmt!="markdown")throw Error(2,"ARGUMENT","cli","diff --format supports json|markdown");}
    }else throw Error(2,"ARGUMENT","cli","Unknown diff option");
   }
   const auto before=loadReportFile(argv[2]),after=loadReportFile(argv[3]);
   const auto diff=v10::diffReports(before,after);
   const auto rendered=fmt=="json"?(diff.dump(2)+"\n"):v10::renderDiffMarkdown(diff);
   if(!output.empty())v10::writeTextOutput(output,rendered);
   if(!emit(STD_OUTPUT_HANDLE,rendered))return 6;
   return 0;
  }catch(const Error& e){emit(STD_ERROR_HANDLE,Json({{"code",e.code},{"message",e.what()},{"nativeError",e.native}}).dump()+"\n");return e.exitCode;}
  catch(const std::exception& e){emit(STD_ERROR_HANDLE,Json({{"code","INTERNAL_ERROR"},{"message",e.what()}}).dump()+"\n");return 5;}
 }
 if(argc>=2&&std::wstring(argv[1])==L"run"){
  try{const auto options=m1::parseOptions({argv+2,argv+argc});CancellationScope handler;
   auto out=m1::run(options,[]{return cancelled.load();},[&](const Json& event){if(options.verbose||event.value("phase","")=="failure"||event.value("phase","")=="interactive_ready")emit(STD_ERROR_HANDLE,event.dump()+"\n");});
   auto serialized=rev10::serializeReport(out.report);
   std::string rendered=options.format=="json"?serialized:options.format=="markdown"?v10::renderMarkdown(out.report):options.format=="html"?v10::renderHtml(out.report):(out.report.at("behavioralObservation").dump(2)+"\n");
   if(!options.output.empty()){
    if(options.format=="markdown"||options.format=="html")v10::writeTextOutput(options.output,rendered);
    else exportReport(options.output,out.report,serialized);
   }
   if(!emit(STD_OUTPUT_HANDLE,rendered))return 6;return out.exitCode;
  }catch(const Error& e){emit(STD_ERROR_HANDLE,Json({{"code",e.code},{"message",e.what()},{"nativeError",e.native}}).dump()+"\n");return e.exitCode;}
  catch(const std::exception& e){emit(STD_ERROR_HANDLE,Json({{"code","INTERNAL_ERROR"},{"message",e.what()}}).dump()+"\n");return 5;}
 }
 if(argc>=2 && std::wstring(argv[1])==L"trace") {
  try {const auto options=trace::parseTraceOptions({argv+2,argv+argc});CancellationScope handler;
   auto out=trace::trace(options,[]{return cancelled.load();},[&](const std::string& session){if(options.verbose)emit(STD_ERROR_HANDLE,"trace-ready "+session+"\n");});
    rev10::projectReport(out,{rev10::Request::Entry::trace,!options.observation.baseline.empty()?rev10::Request::Input::baseline:!options.observation.exe.empty()?rev10::Request::Input::exe:rev10::Request::Input::pid,options.observation.pid!=0},rev10::emptyObservation(),true);
    const auto serialized=rev10::serializeReport(out.report);if(!options.output.empty())exportReport(options.output,out.report,serialized);
   if(options.verbose || out.exitCode)emit(STD_ERROR_HANDLE,out.report.at("diagnostics").dump()+"\n");
   const auto display="Native trace: "+out.report.at("behavioralObservation").at("status").dump()+"\nAnalysis: "+out.report.at("analysis").at("status").dump()+"\nCapabilities: "+out.report.at("capabilityResults").dump(2)+"\nLimitations: "+out.report.at("limitations").dump()+"\n";
   if(!emit(STD_OUTPUT_HANDLE,options.json?serialized:display))return 6;return out.exitCode;
  }catch(const Error& e){emit(STD_ERROR_HANDLE,Json({{"code",e.code},{"message",e.what()},{"nativeError",e.native}}).dump()+"\n");return e.exitCode;}
   catch(const std::exception& e){emit(STD_ERROR_HANDLE,Json({{"code","INTERNAL_ERROR"},{"message",e.what()}}).dump()+"\n");return 5;}
 }
 if(argc<3||(std::wstring(argv[1])!=L"analyze"&&std::wstring(argv[1])!=L"observe")){emit(STD_ERROR_HANDLE,"Expected analyze, observe, run, diff, or trace; see --help\n");return 2;}
 bool runtime=std::wstring(argv[1])==L"observe",json=false,verbose=false;std::string format="summary";std::wstring output;ObserveOptions opts;std::vector<std::wstring> seen;
 try{
  for(int i=runtime?2:3;i<argc;++i){
   std::wstring arg=argv[i];if(std::find(seen.begin(),seen.end(),arg)!=seen.end())throw Error(2,"ARGUMENT","cli","Duplicate argument");seen.push_back(arg);
   if(arg==L"--json"){json=true;format="json";}else if(arg==L"--verbose")verbose=true;
   else if(arg==L"--output"||arg==L"--format"||(runtime&&(arg==L"--pid"||arg==L"--exe"||arg==L"--baseline"||arg==L"--cycles"||arg==L"--interval-ms"))){
    if(++i>=argc||!argv[i][0]||std::wstring(argv[i]).rfind(L"--",0)==0)throw Error(2,"ARGUMENT","cli","Missing option value");std::wstring value=argv[i];
    if(arg==L"--output")output=value;else if(arg==L"--exe")opts.exe=value;else if(arg==L"--baseline")opts.baseline=value;
    else if(arg==L"--format"){format=lower(utf8(value));if(format!="json"&&format!="summary"&&format!="markdown"&&format!="html")throw Error(2,"ARGUMENT","cli","Expected --format json|summary|markdown|html");if(format=="json")json=true;}
    else{uint64_t number=0;for(auto c:value){if(c<L'0'||c>L'9'||number>429496729ULL)throw Error(2,"ARGUMENT","cli","Expected bounded decimal number");number=number*10+unsigned(c-L'0');}if(number>MAXDWORD)throw Error(2,"ARGUMENT","cli","Number out of range");
     if(arg==L"--pid"){if(!number)throw Error(2,"ARGUMENT","cli","PID must be positive");opts.pid=static_cast<DWORD>(number);}else if(arg==L"--cycles")opts.cycles=static_cast<unsigned>(number);else opts.intervalMs=static_cast<unsigned>(number);
    }
   }else throw Error(2,"ARGUMENT","cli","Unknown option; see --help");
  }
  auto out=runtime?observe(opts):analyze(argv[2]);
  rev10::projectReport(out,{runtime?rev10::Request::Entry::observe:rev10::Request::Entry::analyze,!runtime||!opts.exe.empty()?rev10::Request::Input::exe:!opts.baseline.empty()?rev10::Request::Input::baseline:rev10::Request::Input::pid,opts.pid!=0},rev10::emptyObservation(),true);
  rev10::validateReport(out.report);auto serialized=rev10::serializeReport(out.report);
  std::string display;
  if(format=="json")display=serialized;
  else if(format=="markdown")display=v10::renderMarkdown(out.report);
  else if(format=="html")display=v10::renderHtml(out.report);
  else if(runtime){auto& rt=out.report["runtimeObservation"];display="Runtime observation: "+rt["status"].dump()+"\n"+rt.dump(2)+"\nDiagnostics: "+out.report["diagnostics"].dump()+"\n";}
  else display=summary(out.report);
  if((runtime||!out.exitCode)&&!output.empty()){
   if(format=="markdown"||format=="html")v10::writeTextOutput(output,display);
   else exportReport(output,out.report,serialized);
  }
  if(verbose||out.exitCode)emit(STD_ERROR_HANDLE,out.report["diagnostics"].dump()+"\n");
  if(!emit(STD_OUTPUT_HANDLE,json?serialized:display))return 6;return out.exitCode;
 }catch(const Error&e){emit(STD_ERROR_HANDLE,Json({{"code",e.code},{"message",e.what()},{"nativeError",e.native}}).dump()+"\n");return e.exitCode;}
 catch(const std::exception&e){emit(STD_ERROR_HANDLE,Json({{"code","INTERNAL_ERROR"},{"message",e.what()}}).dump()+"\n");return 5;}
}
