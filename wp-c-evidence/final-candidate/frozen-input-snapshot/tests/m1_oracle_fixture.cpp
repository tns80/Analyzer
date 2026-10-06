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
 SYSTEMTIME local{},input{},converted{};input.wYear=2026;input.wMonth=1;input.wDay=15;input.wHour=12;
 TIME_ZONE_INFORMATION timezone{};DYNAMIC_TIME_ZONE_INFORMATION dynamic{};
 auto called=[&](const char* api,int ordinal,const char* argument){return write("oracle_call",{{"api",api},{"ordinal",ordinal},{"timezoneArgument",argument}});};
 auto returned=[&](const char* api,int ordinal,const char* argument){DWORD after=GetLastError();return write("oracle_returned",{{"api",api},{"ordinal",ordinal},{"timezoneArgument",argument},{"lastError",after},{"outputInspected",false}});};
 if(!called("GetLocalTime",1,"not_applicable"))return 8;
 SetLastError(0x13579bdf);GetLocalTime(&local);if(!returned("GetLocalTime",1,"not_applicable"))return 9;
 if(!called("GetTimeZoneInformation",2,"not_applicable"))return 8;
 GetTimeZoneInformation(&timezone);if(!returned("GetTimeZoneInformation",2,"not_applicable"))return 9;
 if(!called("GetDynamicTimeZoneInformation",3,"not_applicable"))return 8;
 GetDynamicTimeZoneInformation(&dynamic);if(!returned("GetDynamicTimeZoneInformation",3,"not_applicable"))return 9;
 if(!called("SystemTimeToTzSpecificLocalTime",4,"null"))return 8;
 SystemTimeToTzSpecificLocalTime(nullptr,&input,&converted);if(!returned("SystemTimeToTzSpecificLocalTime",4,"null"))return 9;
 TIME_ZONE_INFORMATION explicitTimezone{};
 if(!called("SystemTimeToTzSpecificLocalTime",5,"non_null"))return 8;
 SystemTimeToTzSpecificLocalTime(&explicitTimezone,&input,&converted);if(!returned("SystemTimeToTzSpecificLocalTime",5,"non_null"))return 9;
 if(WaitForSingleObject(end,10000)!=WAIT_OBJECT_0){write("end_timeout");return 10;}
 if(!write("exiting",{{"exitCode",0}}))return 11;
 CloseHandle(go);CloseHandle(end);CloseHandle(log);return 0;
}
