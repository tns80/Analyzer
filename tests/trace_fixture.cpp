// Owned bring-up fixture. N2 runs only the independent oracle, without attachment.
#include <windows.h>
#include <tlhelp32.h>
#include <nlohmann/json.hpp>
#include <atomic>
#include <iostream>
#include <thread>
#include <iomanip>
#include <sstream>
#include <filesystem>
#include <array>
#include <cstring>
#include <barrier>
using Json=nlohmann::json;
#ifdef ANALYZER_CALLER_FIXTURE
extern "C" __declspec(dllimport) void __cdecl TraceCaller(SYSTEMTIME*);
#endif
static bool emit(const Json& value) {
    const auto bytes=value.dump()+"\n";DWORD written=0;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),bytes.data(),static_cast<DWORD>(bytes.size()),&written,nullptr) && written==bytes.size();
}
#ifdef ANALYZER_CALLER_FIXTURE
// Independent oracle from this fixture's own loader/PE headers, before attachment.
static Json moduleOracle(const wchar_t* name) {
    const auto module=GetModuleHandleW(name);
    if(!module)throw std::runtime_error("owned caller module missing");
    const auto base=reinterpret_cast<std::uintptr_t>(module);
    const auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    const auto nt=reinterpret_cast<const IMAGE_NT_HEADERS*>(base+dos->e_lfanew);
    std::ostringstream address;address<<"0x"<<std::hex<<std::setw(16)<<std::setfill('0')<<base;
    return {{"base",address.str()},{"size",nt->OptionalHeader.SizeOfImage}};
}
#endif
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
    Json ready{{"kind","ready"},{"pid",pid},{"parentPid",parent},{"creationTimeTicks",std::to_string(ticks)},
        {"path",utf8},{"architecture",sizeof(void*)==8?"x64":"x86"},{"oracle","owned-source GetLocalTime once per GO"}};
#ifdef ANALYZER_CALLER_FIXTURE
    using Caller=void (__cdecl*)(SYSTEMTIME*);
    const auto directory=std::filesystem::path(path).parent_path();
    HMODULE callerA=LoadLibraryW((directory/L"caller_a.dll").c_str());
    HMODULE callerB=LoadLibraryW((directory/L"caller_b.dll").c_str());
    if(!callerA || !callerB)return 8;
    auto callA=reinterpret_cast<Caller>(GetProcAddress(callerA,"TraceCaller"));
    auto callB=reinterpret_cast<Caller>(GetProcAddress(callerB,"TraceCaller"));
    if(!callA || !callB)return 9;
    ready["callerModules"]={{"trace_fixture.exe",moduleOracle(nullptr)},{"trace_caller.dll",moduleOracle(L"trace_caller.dll")}};
    ready["callerModules"]["caller_a.dll"]=moduleOracle(L"caller_a.dll");
    ready["callerModules"]["caller_b.dll"]=moduleOracle(L"caller_b.dll");
#endif
    if (!emit(ready)) return 6;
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
        else if(command=='m' || command=='t' || command=='r' || command=='j') {
            Json expected=Json::array();SYSTEMTIME local{};
            if(command=='m') {
                GetLocalTime(&local);callA(&local);callB(&local);
                for(const char* name:{"trace_fixture.exe","caller_a.dll","caller_b.dll"})
                    expected.push_back({{"tid",GetCurrentThreadId()},{"module",name},{"count",1},{"generation",0}});
                calls+=3;
            } else if(command=='t') {
                std::array<DWORD,4> tids{};std::array<WORD,4> years{};std::array<std::thread,4> threads;
                std::barrier start(5);
                for(std::size_t i=0;i<4;++i)threads[i]=std::thread([&,i] {
                    tids[i]=GetCurrentThreadId();SYSTEMTIME value{};
                    start.arrive_and_wait();
                    for(unsigned j=0;j<5;++j){callA(&value);callB(&value);}years[i]=value.wYear;
                });
                start.arrive_and_wait();for(auto& thread:threads)thread.join();
                for(std::size_t i=0;i<4;++i) {
                    if(years[i]<2020)okay=false;
                    for(const char* name:{"caller_a.dll","caller_b.dll"})
                        expected.push_back({{"tid",tids[i]},{"module",name},{"count",5},{"generation",0}});
                }
                calls+=40;local.wYear=years[0];
            } else if(command=='r') {
                callA(&local);
                const auto before=moduleOracle(L"caller_a.dll");
                if(!FreeLibrary(callerA) || GetModuleHandleW(L"caller_a.dll")) {okay=false;break;}
                callerA=LoadLibraryW((directory/L"caller_a.dll").c_str());
                if(!callerA) {okay=false;break;}
                callA=reinterpret_cast<Caller>(GetProcAddress(callerA,"TraceCaller"));
                if(!callA) {okay=false;break;}
                const auto after=moduleOracle(L"caller_a.dll");callA(&local);calls+=2;
                expected.push_back({{"tid",GetCurrentThreadId()},{"module","caller_a.dll"},{"count",1},{"generation",0},{"range",before}});
                expected.push_back({{"tid",GetCurrentThreadId()},{"module","caller_a.dll"},{"count",1},{"generation",1},{"range",after}});
            } else {
                // Owned JIT-like callsite: immutable machine-code thunk, never target/product memory access.
#ifdef _WIN64
                unsigned char code[]={0x48,0x83,0xec,0x28,0x48,0xb8,0,0,0,0,0,0,0,0,0xff,0xd0,0x48,0x83,0xc4,0x28,0xc3};
                constexpr std::size_t operand=6;
#else
                unsigned char code[]={0xff,0x74,0x24,0x04,0xb8,0,0,0,0,0xff,0xd0,0xc3};
                constexpr std::size_t operand=5;
#endif
                const auto entry=reinterpret_cast<std::uintptr_t>(&GetLocalTime);std::memcpy(code+operand,&entry,sizeof(entry));
                void* page=VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);DWORD old=0;
                if(!page){okay=false;break;}std::memcpy(page,code,sizeof(code));
                if(!VirtualProtect(page,4096,PAGE_EXECUTE_READ,&old) || !FlushInstructionCache(GetCurrentProcess(),page,sizeof(code))) {
                    VirtualFree(page,0,MEM_RELEASE);okay=false;break;
                }
                reinterpret_cast<Caller>(page)(&local);VirtualFree(page,0,MEM_RELEASE);++calls;
                expected.push_back({{"tid",GetCurrentThreadId()},{"module",nullptr},{"count",1},{"generation",nullptr}});
            }
            okay=okay && emit({{"kind","matrix"},{"command",std::string(1,command)},{"expected",expected},
                {"pid",pid},{"totalCalls",calls},{"year",local.wYear}});
        }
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
    quit=true;beat.join();
#ifdef ANALYZER_CALLER_FIXTURE
    FreeLibrary(callerA);FreeLibrary(callerB);
#endif
    return okay?0:7;
}
