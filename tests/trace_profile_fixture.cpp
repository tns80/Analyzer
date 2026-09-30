// Owned N5 oracle. Its own function results are acceptance data, never agent collection.
#include <windows.h>
#include <nlohmann/json.hpp>
#include <atomic>
#include <cerrno>
#include <ctime>
#include <iostream>
#include <thread>
#include <sstream>
#include <iomanip>
#include <type_traits>
using Json=nlohmann::json;
static bool emit(const Json& j) {
    const auto text=j.dump()+"\n";DWORD done=0;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),text.data(),static_cast<DWORD>(text.size()),&done,nullptr) && done==text.size();
}
static std::string hex(std::uintptr_t p) {std::ostringstream s;s<<"0x"<<std::hex<<std::setw(16)<<std::setfill('0')<<p;return s.str();}
static std::string utf8(const std::wstring& s) {
    const auto n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);
    if(!n)throw std::runtime_error("UTF8");std::string out(n,'\0');
    WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),out.data(),n,nullptr,nullptr);return out;
}
template<class T> T symbol(HMODULE module,const char* name) {
    const auto p=GetProcAddress(module,name);if(!p)throw std::runtime_error(std::string("missing export: ")+name);
    return reinterpret_cast<T>(p);
}
static Json systemTime(const SYSTEMTIME& t) {
    return Json::array({t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,t.wMilliseconds});
}
static Json tmValue(const tm* t) {
    if(!t)return nullptr;
    return Json::array({t->tm_year,t->tm_mon,t->tm_mday,t->tm_hour,t->tm_min,t->tm_sec,t->tm_wday,t->tm_yday,t->tm_isdst});
}
static constexpr const char* winApis[]={"GetTimeZoneInformation","GetDynamicTimeZoneInformation","GetTimeZoneInformationForYear",
    "GetLocalTime","SystemTimeToTzSpecificLocalTime","SystemTimeToTzSpecificLocalTimeEx",
    "TzSpecificLocalTimeToSystemTime","TzSpecificLocalTimeToSystemTimeEx","FileTimeToLocalFileTime"};
static constexpr const char* crtApis[]={"_localtime32","_localtime32_s","_localtime64","_localtime64_s",
    "_mktime32","_mktime64","_tzset","_get_timezone","_get_daylight","_get_dstbias"};
static Json exports(HMODULE module,const char* const* begin,const char* const* end) {
    Json rows=Json::array();
    for(auto p=begin;p!=end;++p) {const auto entry=GetProcAddress(module,*p);if(!entry)throw std::runtime_error(*p);
        rows.push_back({{"api",*p},{"address",hex(reinterpret_cast<std::uintptr_t>(entry))}});}
    return rows;
}
static Json profile(HMODULE base,HMODULE crt,const TIME_ZONE_INFORMATION& zone,const DYNAMIC_TIME_ZONE_INFORMATION& dynamic) {
    Json rows=Json::array();
    auto call=[&](const char* api,const char* context,auto invoke) {
        SetLastError(0x1234);errno=123;
        Json outcome=invoke();const DWORD error=GetLastError();const int cerror=errno;
        rows.push_back({{"api",api},{"timezoneContext",context},{"pid",GetCurrentProcessId()},{"tid",GetCurrentThreadId()},
            {"directCalls",1},{"outcome",outcome},{"lastErrorAfter",error},{"fixtureErrnoAfter",cerror}});
    };
    call("GetTimeZoneInformation","system_default_requested",[&]{TIME_ZONE_INFORMATION out{};
        auto code=symbol<decltype(&GetTimeZoneInformation)>(base,"GetTimeZoneInformation")(&out);
        return Json{{"ok",code!=TIME_ZONE_ID_INVALID},{"result",code},{"bias",out.Bias}};});
    call("GetDynamicTimeZoneInformation","system_default_requested",[&]{DYNAMIC_TIME_ZONE_INFORMATION out{};
        auto code=symbol<decltype(&GetDynamicTimeZoneInformation)>(base,"GetDynamicTimeZoneInformation")(&out);
        return Json{{"ok",code!=TIME_ZONE_ID_INVALID},{"result",code},{"bias",out.Bias}};});
    for(bool explicitZone:{false,true}) {
        const char* context=explicitZone?"explicit_argument":"system_default_requested";
        call("GetTimeZoneInformationForYear",context,[&]{TIME_ZONE_INFORMATION out{};auto input=dynamic;
            const auto code=symbol<decltype(&GetTimeZoneInformationForYear)>(base,"GetTimeZoneInformationForYear")(2024,explicitZone?&input:nullptr,&out);
            return Json{{"ok",code!=0},{"result",code},{"bias",out.Bias}};});
        const SYSTEMTIME input{2024,1,1,15,12,34,56,0};
        call("SystemTimeToTzSpecificLocalTime",context,[&]{SYSTEMTIME out{};
            auto code=symbol<decltype(&SystemTimeToTzSpecificLocalTime)>(base,"SystemTimeToTzSpecificLocalTime")(explicitZone?&zone:nullptr,&input,&out);
            return Json{{"ok",code!=0},{"result",code},{"value",systemTime(out)}};});
        call("SystemTimeToTzSpecificLocalTimeEx",context,[&]{SYSTEMTIME out{};
            auto code=symbol<decltype(&SystemTimeToTzSpecificLocalTimeEx)>(base,"SystemTimeToTzSpecificLocalTimeEx")(explicitZone?&dynamic:nullptr,&input,&out);
            return Json{{"ok",code!=0},{"result",code},{"value",systemTime(out)}};});
        call("TzSpecificLocalTimeToSystemTime",context,[&]{SYSTEMTIME out{};
            auto code=symbol<decltype(&TzSpecificLocalTimeToSystemTime)>(base,"TzSpecificLocalTimeToSystemTime")(explicitZone?&zone:nullptr,&input,&out);
            return Json{{"ok",code!=0},{"result",code},{"value",systemTime(out)}};});
        call("TzSpecificLocalTimeToSystemTimeEx",context,[&]{SYSTEMTIME out{};
            auto code=symbol<decltype(&TzSpecificLocalTimeToSystemTimeEx)>(base,"TzSpecificLocalTimeToSystemTimeEx")(explicitZone?&dynamic:nullptr,&input,&out);
            return Json{{"ok",code!=0},{"result",code},{"value",systemTime(out)}};});
    }
    call("GetLocalTime","system_default_requested",[&]{SYSTEMTIME out{};symbol<decltype(&GetLocalTime)>(base,"GetLocalTime")(&out);
        return Json{{"ok",out.wYear>=2020},{"year",out.wYear}};});
    call("FileTimeToLocalFileTime","system_default_requested",[&]{const FILETIME input{0x69050000,0x01da4731};FILETIME out{};
        const auto code=symbol<decltype(&FileTimeToLocalFileTime)>(base,"FileTimeToLocalFileTime")(&input,&out);
        return Json{{"ok",code!=0},{"result",code},{"value",std::to_string((std::uint64_t(out.dwHighDateTime)<<32)|out.dwLowDateTime)}};});
    const __time32_t time32=1600000000;const __time64_t time64=1600000000;
    call("_tzset","unknown",[&]{symbol<decltype(&_tzset)>(crt,"_tzset")();return Json{{"ok",true}};});
    call("_localtime32","unknown",[&]{const auto out=symbol<decltype(&_localtime32)>(crt,"_localtime32")(&time32);return Json{{"ok",out!=nullptr},{"value",tmValue(out)}};});
    call("_localtime64","unknown",[&]{const auto out=symbol<decltype(&_localtime64)>(crt,"_localtime64")(&time64);return Json{{"ok",out!=nullptr},{"value",tmValue(out)}};});
    call("_localtime32_s","unknown",[&]{tm out{};const auto code=symbol<decltype(&_localtime32_s)>(crt,"_localtime32_s")(&out,&time32);return Json{{"ok",code==0},{"result",code},{"value",tmValue(&out)}};});
    call("_localtime64_s","unknown",[&]{tm out{};const auto code=symbol<decltype(&_localtime64_s)>(crt,"_localtime64_s")(&out,&time64);return Json{{"ok",code==0},{"result",code},{"value",tmValue(&out)}};});
    call("_mktime32","unknown",[&]{tm input{};input.tm_year=120;input.tm_mon=8;input.tm_mday=13;input.tm_hour=12;input.tm_isdst=-1;
        const auto code=symbol<decltype(&_mktime32)>(crt,"_mktime32")(&input);return Json{{"ok",code!=-1},{"result",code}};});
    call("_mktime64","unknown",[&]{tm input{};input.tm_year=120;input.tm_mon=8;input.tm_mday=13;input.tm_hour=12;input.tm_isdst=-1;
        const auto code=symbol<decltype(&_mktime64)>(crt,"_mktime64")(&input);return Json{{"ok",code!=-1},{"result",code}};});
    call("_get_timezone","unknown",[&]{long out=0;auto code=symbol<decltype(&_get_timezone)>(crt,"_get_timezone")(&out);return Json{{"ok",code==0},{"result",code},{"value",out}};});
    call("_get_daylight","unknown",[&]{int out=0;auto code=symbol<decltype(&_get_daylight)>(crt,"_get_daylight")(&out);return Json{{"ok",code==0},{"result",code},{"value",out}};});
    call("_get_dstbias","unknown",[&]{long out=0;auto code=symbol<decltype(&_get_dstbias)>(crt,"_get_dstbias")(&out);return Json{{"ok",code==0},{"result",code},{"value",out}};});
    return rows;
}
int main() {
    HMODULE crt=nullptr;
    try {
        auto base=GetModuleHandleW(L"KernelBase.dll");if(!base)return 2;
        TIME_ZONE_INFORMATION zone{};DYNAMIC_TIME_ZONE_INFORMATION dynamic{};
        if(GetTimeZoneInformation(&zone)==TIME_ZONE_ID_INVALID || GetDynamicTimeZoneInformation(&dynamic)==TIME_ZONE_ID_INVALID)return 3;
        FILETIME created{},exited{},kernel{},user{};GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user);
        std::wstring path(32768,L'\0');DWORD size=static_cast<DWORD>(path.size());if(!QueryFullProcessImageNameW(GetCurrentProcess(),0,path.data(),&size))return 4;path.resize(size);
        emit({{"kind","ready"},{"pid",GetCurrentProcessId()},{"path",utf8(path)},{"architecture",sizeof(void*)==8?"x64":"x86"},
            {"creationTimeTicks",std::to_string((std::uint64_t(created.dwHighDateTime)<<32)|created.dwLowDateTime)},
            {"ucrtInitiallyLoaded",GetModuleHandleW(L"ucrtbase.dll")!=nullptr},{"winExports",exports(base,std::begin(winApis),std::end(winApis))}});
        std::atomic<bool> quit=false;std::atomic<unsigned> heartbeat=0;
        std::thread beat([&]{while(!quit){++heartbeat;Sleep(10);}});
        bool okay=true;char command;
        try {
            while(std::cin.get(command)) {
                if(command=='q')break;
                if(command=='h')emit({{"kind","heartbeat"},{"value",heartbeat.load()}});
                else if(command=='l') {
                    if(crt)throw std::runtime_error("already loaded");
                    crt=LoadLibraryExW(L"ucrtbase.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);if(!crt)throw std::runtime_error("UCRT load");
                    emit({{"kind","loaded"},{"exports",exports(crt,std::begin(crtApis),std::end(crtApis))}});
                } else if(command=='p') {
                    if(!crt)throw std::runtime_error("UCRT unavailable");
                    emit({{"kind","profile"},{"rows",profile(base,crt,zone,dynamic)}});
                } else if(command=='u') {
                    if(!crt || !FreeLibrary(crt))throw std::runtime_error("UCRT unload");crt=nullptr;
                    emit({{"kind","unloaded"},{"ucrtStillLoaded",GetModuleHandleW(L"ucrtbase.dll")!=nullptr}});
                }
            }
        } catch(const std::exception& e) {emit({{"kind","error"},{"message",e.what()}});okay=false;}
        quit=true;beat.join();if(crt)FreeLibrary(crt);return okay?0:5;
    } catch(const std::exception& e) {emit({{"kind","error"},{"message",e.what()}});if(crt)FreeLibrary(crt);return 6;}
}
