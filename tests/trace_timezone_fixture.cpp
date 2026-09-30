// Owned independent N5 oracle. /MT: no initial dynamic UCRT dependency.
// Only this fixture loads/unloads its own system UCRT reference; Analyzer does not.
#include <windows.h>
#include <time.h>
#include <errno.h>
#include <type_traits>
#include <barrier>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>
#include <nlohmann/json.hpp>
using Json=nlohmann::json;
static_assert(sizeof(long)==4 && sizeof(int)==4 && sizeof(__time32_t)==4 && sizeof(__time64_t)==8);
namespace {
std::mutex outputMutex;std::ofstream oracle;HMODULE crt=nullptr;
TIME_ZONE_INFORMATION explicitZoneInfo{};DYNAMIC_TIME_ZONE_INFORMATION explicitDynamicInfo{};
const char* winExports[]={"GetTimeZoneInformation","GetDynamicTimeZoneInformation","GetTimeZoneInformationForYear","GetLocalTime",
    "SystemTimeToTzSpecificLocalTime","SystemTimeToTzSpecificLocalTimeEx","TzSpecificLocalTimeToSystemTime","TzSpecificLocalTimeToSystemTimeEx","FileTimeToLocalFileTime"};
const char* crtExports[]={"_localtime32","_localtime32_s","_localtime64","_localtime64_s","_mktime32","_mktime64","_tzset","_get_timezone","_get_daylight","_get_dstbias"};
std::string modulePath(HMODULE module) {
    if(!module)return {};wchar_t buffer[32768];auto n=GetModuleFileNameW(module,buffer,32768);if(!n||n>=32768)return {};
    const auto bytes=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,buffer,n,nullptr,0,nullptr,nullptr);
    std::string result(bytes,'\0');WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,buffer,n,result.data(),bytes,nullptr,nullptr);return result;
}
template<size_t N> Json exports(HMODULE module,const char* const (&names)[N]) {
    Json result=Json::array();for(const auto* symbol:names){
        const auto address=GetProcAddress(module,symbol);HMODULE implementation=nullptr;
        if(address)GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,reinterpret_cast<LPCWSTR>(address),&implementation);
        std::ostringstream hex;hex<<"0x"<<std::hex<<std::setw(16)<<std::setfill('0')<<reinterpret_cast<std::uintptr_t>(address);
        result.push_back({{"symbol",symbol},{"address",address?Json(hex.str()):Json(nullptr)},
            {"exportModulePath",modulePath(module)},{"implementationModulePath",modulePath(implementation)}});
    }return result;
}
void log(Json j) {std::lock_guard lock(outputMutex);auto s=j.dump();oracle<<s<<'\n';oracle.flush();std::cout<<s<<std::endl;}
template<class T> std::string bytes(const T& v) {
    const auto* p=reinterpret_cast<const unsigned char*>(&v);std::string s;
    const char* hex="0123456789abcdef";for(size_t n=0;n<sizeof(v);++n){s+=hex[p[n]>>4];s+=hex[p[n]&15];}return s;
}
template<class T> T function(HMODULE m,const char* name) {
    auto p=m?GetProcAddress(m,name):nullptr;if(!p)throw std::runtime_error(std::string("missing export: ")+name);
    return reinterpret_cast<T>(p);
}
template<class F> auto capture(F&& call,DWORD& error,int* errorPointer,int& crtError) {
    if constexpr(std::is_void_v<std::invoke_result_t<F>>) {call();error=GetLastError();crtError=*errorPointer;}
    else {auto result=call();error=GetLastError();crtError=*errorPointer;return result;}
}
Json invoke(const std::string& api,bool explicitZone) {
    SYSTEMTIME input{2024,1,2,2,12,34,56,0},out{};FILETIME ft{},local{};
    SystemTimeToFileTime(&input,&ft);
    TIME_ZONE_INFORMATION zone=explicitZoneInfo;DYNAMIC_TIME_ZONE_INFORMATION dynamic=explicitDynamicInfo;
    __time32_t t32=1700000000;__time64_t t64=1700000000;
    tm calendar{};calendar.tm_year=124;calendar.tm_mon=0;calendar.tm_mday=2;calendar.tm_hour=12;calendar.tm_isdst=-1;
    auto win=GetModuleHandleW(L"kernel32.dll");Json result;
    int* errorPointer=api.starts_with("_")?function<int*(__cdecl*)()>(crt,"_errno")():_errno();
    *errorPointer=0x1234;int crtError=0;DWORD lastError=0;
    FILETIME before{},after{};GetSystemTimeAsFileTime(&before);
#define WIN_CALL(name,...) capture([&]{return function<decltype(&::name)>(win,#name)(__VA_ARGS__);},lastError,errorPointer,crtError)
#define CRT_CALL(name,...) capture([&]{return function<decltype(&::name)>(crt,#name)(__VA_ARGS__);},lastError,errorPointer,crtError)
    SetLastError(0x5a123456);
    if(api=="GetTimeZoneInformation"){result["return"]=WIN_CALL(GetTimeZoneInformation,&zone);result["output"]=bytes(zone);}
    else if(api=="GetDynamicTimeZoneInformation"){result["return"]=WIN_CALL(GetDynamicTimeZoneInformation,&dynamic);result["output"]=bytes(dynamic);}
    else if(api=="GetTimeZoneInformationForYear"){result["return"]=WIN_CALL(GetTimeZoneInformationForYear,2024,explicitZone?&dynamic:nullptr,&zone);result["output"]=bytes(zone);}
    else if(api=="GetLocalTime"){WIN_CALL(GetLocalTime,&out);result["return"]=nullptr;result["output"]=bytes(out);}
    else if(api=="SystemTimeToTzSpecificLocalTime"){result["return"]=WIN_CALL(SystemTimeToTzSpecificLocalTime,explicitZone?&zone:nullptr,&input,&out);result["output"]=bytes(out);}
    else if(api=="SystemTimeToTzSpecificLocalTimeEx"){result["return"]=WIN_CALL(SystemTimeToTzSpecificLocalTimeEx,explicitZone?&dynamic:nullptr,&input,&out);result["output"]=bytes(out);}
    else if(api=="TzSpecificLocalTimeToSystemTime"){result["return"]=WIN_CALL(TzSpecificLocalTimeToSystemTime,explicitZone?&zone:nullptr,&input,&out);result["output"]=bytes(out);}
    else if(api=="TzSpecificLocalTimeToSystemTimeEx"){result["return"]=WIN_CALL(TzSpecificLocalTimeToSystemTimeEx,explicitZone?&dynamic:nullptr,&input,&out);result["output"]=bytes(out);}
    else if(api=="FileTimeToLocalFileTime"){result["return"]=WIN_CALL(FileTimeToLocalFileTime,&ft,&local);result["output"]=bytes(local);}
    else if(api=="_localtime32"){auto p=CRT_CALL(_localtime32,&t32);result["returnNonNull"]=p!=nullptr;result["output"]=p?Json(bytes(*p)):Json(nullptr);}
    else if(api=="_localtime64"){auto p=CRT_CALL(_localtime64,&t64);result["returnNonNull"]=p!=nullptr;result["output"]=p?Json(bytes(*p)):Json(nullptr);}
    else if(api=="_localtime32_s"){result["return"]=CRT_CALL(_localtime32_s,&calendar,&t32);result["output"]=bytes(calendar);}
    else if(api=="_localtime64_s"){result["return"]=CRT_CALL(_localtime64_s,&calendar,&t64);result["output"]=bytes(calendar);}
    else if(api=="_mktime32"){result["return"]=CRT_CALL(_mktime32,&calendar);result["output"]=bytes(calendar);}
    else if(api=="_mktime64"){result["return"]=CRT_CALL(_mktime64,&calendar);result["output"]=bytes(calendar);}
    else if(api=="_tzset"){CRT_CALL(_tzset);result["return"]=nullptr;}
    else if(api=="_get_timezone"){long v=0;result["return"]=CRT_CALL(_get_timezone,&v);result["output"]=v;}
    else if(api=="_get_daylight"){int v=0;result["return"]=CRT_CALL(_get_daylight,&v);result["output"]=v;}
    else if(api=="_get_dstbias"){long v=0;result["return"]=CRT_CALL(_get_dstbias,&v);result["output"]=v;}
    else throw std::runtime_error("API outside fixed fixture profile");
    GetSystemTimeAsFileTime(&after);
    if(api=="GetLocalTime"){
        SYSTEMTIME utc{};FILETIME observed{};
        if(!TzSpecificLocalTimeToSystemTime(nullptr,&out,&utc)||!SystemTimeToFileTime(&utc,&observed))throw std::runtime_error("independent local time bounds conversion");
        auto ticks=[](FILETIME f){ULARGE_INTEGER n{};n.LowPart=f.dwLowDateTime;n.HighPart=f.dwHighDateTime;return n.QuadPart;};
        result["clockBoundsValid"]=ticks(observed)+10000>=ticks(before)&&ticks(observed)<=ticks(after)+10000;
    }
    result["lastError"]=lastError;result["errno"]=crtError;result["api"]=api;result["kind"]="call";
    result["tid"]=GetCurrentThreadId();result["timezoneArgument"]=explicitZone?"non-null":"null";
    return result;
}
}
int main(int argc,char** argv) {
    if(argc!=2)return 2;oracle.open(argv[1],std::ios::binary|std::ios::trunc);if(!oracle)return 3;
    if(GetTimeZoneInformation(&explicitZoneInfo)==TIME_ZONE_ID_INVALID ||
        GetDynamicTimeZoneInformation(&explicitDynamicInfo)==TIME_ZONE_ID_INVALID)return 6;
    FILETIME creation,exit,kernel,user;GetProcessTimes(GetCurrentProcess(),&creation,&exit,&kernel,&user);
    ULARGE_INTEGER ticks{};ticks.LowPart=creation.dwLowDateTime;ticks.HighPart=creation.dwHighDateTime;
    wchar_t path[32768];DWORD length=32768;QueryFullProcessImageNameW(GetCurrentProcess(),0,path,&length);
    log({{"kind","ready"},{"pid",GetCurrentProcessId()},{"creationTimeTicks",std::to_string(ticks.QuadPart)},
        {"pointerWidth",sizeof(void*)},{"time32Width",sizeof(__time32_t)},{"time64Width",sizeof(__time64_t)},
        {"ucrtInitiallyLoaded",GetModuleHandleW(L"ucrtbase.dll")!=nullptr},
        {"win32Exports",exports(GetModuleHandleW(L"kernel32.dll"),winExports)},
        {"apiSetAlreadyLoadedMapping",modulePath(GetModuleHandleW(L"api-ms-win-core-timezone-l1-1-0.dll"))}});
    try {std::string line;while(std::getline(std::cin,line)) {
        std::istringstream command(line);std::string operation;command>>operation;
        if(operation=="h")log({{"kind","heartbeat"}});
        else if(operation=="load") {
            if(crt)throw std::runtime_error("duplicate own UCRT load");
            wchar_t system[32768];auto n=GetSystemDirectoryW(system,32768);if(!n||n>=32768)throw std::runtime_error("system path");
            std::wstring library(system,n);library+=L"\\ucrtbase.dll";crt=LoadLibraryW(library.c_str());
            if(!crt)throw std::runtime_error("UCRT load failed");log({{"kind","loaded"},{"ucrtExports",exports(crt,crtExports)}});
        } else if(operation=="unload") {
            if(!crt||!FreeLibrary(crt))throw std::runtime_error("UCRT unload failed");crt=nullptr;
            log({{"kind","unloaded"},{"ucrtStillLoaded",GetModuleHandleW(L"ucrtbase.dll")!=nullptr}});
        } else if(operation=="static") {
            const __time64_t t=1700000000;const auto* local=::_localtime64(&t);const auto* utc=::_gmtime64(&t);const auto now=::_time64(nullptr);
            log({{"kind","static_oracle"},{"localtimeNonNull",local!=nullptr},{"gmtimeNonNull",utc!=nullptr},{"timePositive",now>0},
                {"ucrtStillMissing",GetModuleHandleW(L"ucrtbase.dll")==nullptr}});
        } else if(operation=="call") {
            std::string api,context;unsigned count=0,threads=0;command>>api>>count>>threads>>context;
            if((count!=1&&count!=7&&count!=5)||(threads!=1&&threads!=4)||(context!="null"&&context!="explicit"))throw std::runtime_error("bad oracle command");
            std::barrier gate(static_cast<std::ptrdiff_t>(threads));std::vector<std::thread> workers;
            for(unsigned t=0;t<threads;++t)workers.emplace_back([&]{gate.arrive_and_wait();for(unsigned n=0;n<count;++n)log(invoke(api,context=="explicit"));});
            for(auto& worker:workers)worker.join();
            log({{"kind","complete"},{"api",api},{"actualCalls",count*threads},{"threads",threads},{"perThread",count},{"context",context}});
        } else if(operation=="q") {
            // Approved A never requests a UCRT unload; process termination owns cleanup.
            crt=nullptr;log({{"kind","natural_exit"},{"exitCode",0}});return 0;
        }
        else throw std::runtime_error("unknown fixture command");
    }}catch(const std::exception& e){log({{"kind","error"},{"message",e.what()}});return 4;}
    return 5; // EOF is not the controlled natural-exit oracle.
}
