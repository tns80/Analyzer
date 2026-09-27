#include "core.h"
#include <iostream>
#include <fcntl.h>
#include <io.h>
namespace {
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
  "analyzer --help | --version\nStatic-only Windows x64 Analyzer. No target execution.\n"
  "Local ordinary files only; reparse, device, network and ADS paths are rejected.\n"
  "Output never overwrites existing files. Partial returns 0; check analysis.status.\n");return 0;
 }
 if(argc==2&&std::wstring(argv[1])==L"--version"){emit(STD_OUTPUT_HANDLE,"Analyzer 0.1.0 / schema 1 revision 2 / rules 0.1-r2\n");return 0;}
 if(argc<3||std::wstring(argv[1])!=L"analyze"){emit(STD_ERROR_HANDLE,"Expected analyze <local.exe>; see --help\n");return 2;}
 bool json=false,verbose=false;std::wstring output;
 for(int i=3;i<argc;++i){
  std::wstring arg=argv[i];
  if(arg==L"--json"&&!json)json=true;
  else if(arg==L"--verbose"&&!verbose)verbose=true;
  else if(arg==L"--output"&&output.empty()&&i+1<argc){output=argv[++i];if(output.empty()||output.rfind(L"--",0)==0){emit(STD_ERROR_HANDLE,"Missing output path\n");return 2;}}
  else{emit(STD_ERROR_HANDLE,"Unknown, missing or duplicate argument; see --help\n");return 2;}
 }
 try{
  auto out=analyze(argv[2]);auto serialized=out.report.dump()+"\n";
  if(!out.exitCode&&!output.empty())exportReport(output,out.report,serialized);
  if(verbose||out.exitCode)emit(STD_ERROR_HANDLE,out.report["diagnostics"].dump()+"\n");
  if(!emit(STD_OUTPUT_HANDLE,json?serialized:summary(out.report)))return 6;
  return out.exitCode;
 }catch(const Error& e){emit(STD_ERROR_HANDLE,Json({{"code",e.code},{"message",e.what()},{"nativeError",e.native}}).dump()+"\n");return e.exitCode;}
 catch(const std::exception& e){emit(STD_ERROR_HANDLE,Json({{"code","INTERNAL_ERROR"},{"message",e.what()}}).dump()+"\n");return 5;}
}
