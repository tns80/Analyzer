#include <windows.h>
#include <nlohmann/json.hpp>
#include <string>
using Json=nlohmann::json;
int wmain(int argc,wchar_t** argv){
 if(argc!=4)return 2;
 HANDLE log=CreateFileW(argv[3],GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);if(log==INVALID_HANDLE_VALUE)return 3;
 HANDLE go=OpenEventW(SYNCHRONIZE,FALSE,argv[1]),end=OpenEventW(SYNCHRONIZE,FALSE,argv[2]);if(!go||!end)return 4;
 FILETIME c{},x{},k{},u{};if(!GetProcessTimes(GetCurrentProcess(),&c,&x,&k,&u))return 5;
 const auto created=(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime;DWORD pid=GetCurrentProcessId(),tid=GetCurrentThreadId();
 auto write=[&](const char* phase,Json extras=Json::object()){LARGE_INTEGER q{};QueryPerformanceCounter(&q);
  extras["phase"]=phase;extras["pid"]=pid;extras["creationTimeTicks"]=std::to_string(created);extras["tid"]=tid;extras["qpcTicks"]=std::to_string(q.QuadPart);
  auto bytes=extras.dump()+"\n";DWORD written=0;return WriteFile(log,bytes.data(),static_cast<DWORD>(bytes.size()),&written,nullptr)&&written==bytes.size();};
 if(!write("started"))return 6;
 const char text[]="M1 fixture stdout is isolated\n";DWORD written=0;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),text,sizeof(text)-1,&written,nullptr);
 if(WaitForSingleObject(go,10000)!=WAIT_OBJECT_0){write("go_timeout");return 7;}
 if(!write("oracle_call",{{"api","GetLocalTime"},{"ordinal",1}}))return 8;
 SYSTEMTIME output{};SetLastError(0x13579bdf);GetLocalTime(&output);DWORD after=GetLastError();
 if(!write("oracle_returned",{{"api","GetLocalTime"},{"ordinal",1},{"lastError",after},{"outputInspected",false}}))return 9;
 if(WaitForSingleObject(end,10000)!=WAIT_OBJECT_0){write("end_timeout");return 10;}
 if(!write("exiting",{{"exitCode",0}}))return 11;
 CloseHandle(go);CloseHandle(end);CloseHandle(log);return 0;
}
