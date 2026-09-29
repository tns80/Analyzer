// Owned bring-up fixture. N2 runs only the independent oracle, without attachment.
#include <windows.h>
#include <tlhelp32.h>
#include <nlohmann/json.hpp>
#include <atomic>
#include <iostream>
#include <thread>
using Json=nlohmann::json;
#ifdef ANALYZER_CALLER_FIXTURE
extern "C" __declspec(dllimport) void __cdecl TraceCaller(SYSTEMTIME*);
#endif
static bool emit(const Json& value) {
    const auto bytes=value.dump()+"\n";DWORD written=0;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),bytes.data(),static_cast<DWORD>(bytes.size()),&written,nullptr) && written==bytes.size();
}
int main() {
    const DWORD pid=GetCurrentProcessId();DWORD parent=0;
    HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if (snapshot==INVALID_HANDLE_VALUE) return 2;
    PROCESSENTRY32W row{};row.dwSize=sizeof(row);
    if (Process32FirstW(snapshot,&row)) do {if (row.th32ProcessID==pid) {parent=row.th32ParentProcessID;break;}} while (Process32NextW(snapshot,&row));
    CloseHandle(snapshot);
    FILETIME created{},exit{},kernel{},user{};
    if (!GetProcessTimes(GetCurrentProcess(),&created,&exit,&kernel,&user)) return 3;
    const auto ticks=(std::uint64_t(created.dwHighDateTime)<<32)|created.dwLowDateTime;
    std::wstring path(32768,L'\0');DWORD size=static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(GetCurrentProcess(),0,path.data(),&size)) return 4;
    path.resize(size);int count=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,path.data(),static_cast<int>(size),nullptr,0,nullptr,nullptr);
    if (!count) return 5;
    std::string utf8(static_cast<std::size_t>(count),'\0');WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,path.data(),static_cast<int>(size),utf8.data(),count,nullptr,nullptr);
    if (!emit({{"kind","ready"},{"pid",pid},{"parentPid",parent},{"creationTimeTicks",std::to_string(ticks)},
        {"path",utf8},{"architecture",sizeof(void*)==8?"x64":"x86"},{"oracle","owned-source GetLocalTime once per GO"}})) return 6;
    std::atomic<bool> quit=false;std::atomic<unsigned> heartbeat=0;
    std::thread beat([&]{while (!quit) {++heartbeat;Sleep(10);}});
    unsigned calls=0;char command=0;bool okay=true;
    while (std::cin.get(command)) {
        if (command=='g') {
            SYSTEMTIME local{};GetLocalTime(&local);++calls;
            okay=emit({{"kind","call"},{"api","GetLocalTime"},{"pid",pid},{"tid",GetCurrentThreadId()},
                {"expectedCount",1},{"totalCalls",calls},{"year",local.wYear},{"month",local.wMonth},{"day",local.wDay}});
        }
#ifdef ANALYZER_CALLER_FIXTURE
        else if (command=='d') {
            SYSTEMTIME local{};TraceCaller(&local);++calls;
            okay=emit({{"kind","call"},{"api","GetLocalTime"},{"pid",pid},{"tid",GetCurrentThreadId()},
                {"expectedCount",1},{"totalCalls",calls},{"expectedCaller","trace_caller.dll"},
                {"year",local.wYear},{"month",local.wMonth},{"day",local.wDay}});
        }
#endif
        else if (command=='b') {
            // Low-volume N3B/N4 timing loop: fixed 16 calls, no stress/profile expansion.
            LARGE_INTEGER frequency{},begin{},end{};
            if (!QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&begin)) {okay=false;break;}
            SYSTEMTIME local{};
            for(unsigned i=0;i<16;++i)GetLocalTime(&local);
            if (!QueryPerformanceCounter(&end)) {okay=false;break;}
            calls+=16;
            okay=emit({{"kind","timed_calls"},{"api","GetLocalTime"},{"pid",pid},{"tid",GetCurrentThreadId()},
                {"expectedCount",16},{"totalCalls",calls},{"qpcTicks",std::to_string(end.QuadPart-begin.QuadPart)},
                {"qpcFrequency",std::to_string(frequency.QuadPart)},{"year",local.wYear},{"month",local.wMonth},{"day",local.wDay}});
        } else if (command=='h') okay=emit({{"kind","heartbeat"},{"value",heartbeat.load()},{"totalCalls",calls}});
        else if (command=='q') break;
        if (!okay) break;
    }
    quit=true;beat.join();return okay?0:7;
}
