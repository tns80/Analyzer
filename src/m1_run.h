#pragma once
#include "rev10_contract.h"
#include "m1_wire.h"
#include <functional>
#include <string>
namespace analyzer::m1 {
struct Options {
 std::wstring exe,output;
 std::vector<std::wstring> arguments;
 std::string format="summary";
 unsigned durationMs=1000,maxEvents=1024;
 bool endTarget=false,json=false,verbose=false,captureFromStartup=false,interactive=false,durationSpecified=false,traceRegistry=false,propagateChildren=false,propagateCrossArch=false,extendedRuntimeApis=false;
};
Options parseOptions(const std::vector<std::wstring>&);
std::wstring quoteArgument(const std::wstring&);
using Progress=std::function<void(const Json&)>;
Result run(const Options&,const std::function<bool()>& cancelled,const Progress&);
struct LaunchPolicy {
 std::wstring application,command,cwd;LPSTARTUPINFOW startup=nullptr;DWORD flags=0;
 unsigned requests=0,helperRejected=0;DWORD rootWin32Error=0,ownershipError=0;
 Handle process,thread;DWORD pid=0;std::uint64_t creation=0;
 bool admit(LPCWSTR app,LPWSTR cmd,LPSECURITY_ATTRIBUTES pa,LPSECURITY_ATTRIBUTES ta,BOOL inherit,DWORD f,LPVOID environment,LPCWSTR directory,LPSTARTUPINFOW si){
  if(++requests!=1){++helperRejected;return false;}
  return app&&cmd&&directory&&application==app&&command==cmd&&cwd==directory&&!pa&&!ta&&inherit==TRUE&&f==flags&&!environment&&si==startup;
 }
};
}
