// Independent owned-DLL loader/call/unmap oracle; never reads Analyzer expectations.
#include <windows.h>
#include <tlhelp32.h>
#include <barrier>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>
#include <nlohmann/json.hpp>
using Json=nlohmann::json;
namespace {
std::mutex outputMutex;std::ofstream oracle;
HMODULE owned=nullptr;std::uintptr_t oldBase=0;DWORD oldSize=0;
using Probe=DWORD(WINAPI*)();Probe callable=nullptr;
std::wstring dllPath;
void log(Json row){std::lock_guard lock(outputMutex);oracle<<row.dump()<<'\n';oracle.flush();std::cout<<row.dump()<<std::endl;}
Json state(){
    HMODULE byPath=nullptr,byAddress=nullptr;
    const auto named=GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,dllPath.c_str(),&byPath);
    const auto located=oldBase?GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT|GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        reinterpret_cast<LPCWSTR>(oldBase),&byAddress):FALSE;
    HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,GetCurrentProcessId());
    if(snapshot==INVALID_HANDLE_VALUE)throw std::runtime_error("own module snapshot failed");
    MODULEENTRY32W item{};item.dwSize=sizeof(item);bool listed=false;
    BOOL next=Module32FirstW(snapshot,&item);if(!next){CloseHandle(snapshot);throw std::runtime_error("own module enumeration failed");}
    do{if(CompareStringOrdinal(item.szExePath,-1,dllPath.c_str(),-1,TRUE)==CSTR_EQUAL)listed=true;}while(Module32NextW(snapshot,&item));
    const auto enumError=GetLastError();CloseHandle(snapshot);if(enumError!=ERROR_NO_MORE_FILES)throw std::runtime_error("own module enumeration incomplete");
    Json mappings=Json::array();bool oldImage=false;
    for(auto address=oldBase;oldBase&&address<oldBase+oldSize;){
        MEMORY_BASIC_INFORMATION m{};
        if(!VirtualQuery(reinterpret_cast<void*>(address),&m,sizeof(m)))throw std::runtime_error("own mapping query failed");
        const auto image=m.Type==MEM_IMAGE&&reinterpret_cast<std::uintptr_t>(m.AllocationBase)==oldBase;oldImage|=image;
        mappings.push_back({{"address",address},{"base",reinterpret_cast<std::uintptr_t>(m.BaseAddress)},
            {"allocationBase",reinterpret_cast<std::uintptr_t>(m.AllocationBase)},{"bytes",m.RegionSize},{"state",m.State},{"type",m.Type}});
        const auto end=reinterpret_cast<std::uintptr_t>(m.BaseAddress)+m.RegionSize;
        if(end<=address)throw std::runtime_error("mapping query did not progress");address=end;
    }
    return {{"kind","module_state"},{"namedPresent",named!=FALSE},{"addressPresent",located!=FALSE},
        {"listed",listed},{"oldImageMapped",oldImage},{"oldBase",oldBase},{"oldSize",oldSize},{"mappings",mappings}};
}
// Distinct post-call instructions prevent tail calls and identical-code folding.
__declspec(noinline) DWORD callA(){auto value=callable();volatile DWORD tag=1;return value+tag-1;}
__declspec(noinline) DWORD callB(){auto value=callable();volatile DWORD tag=2;return value+tag-2;}
}
int wmain(int argc,wchar_t** argv){
    if(argc!=2)return 2;oracle.open(argv[1],std::ios::binary|std::ios::trunc);if(!oracle)return 3;
    wchar_t path[32768];auto length=GetModuleFileNameW(nullptr,path,32768);if(!length||length>=32768)return 4;
    dllPath=std::wstring(path,length);dllPath.erase(dllPath.find_last_of(L"\\")+1);dllPath+=L"analyzer-n5-lifecycle-probe.dll";
    FILETIME created,exit,kernel,user;if(!GetProcessTimes(GetCurrentProcess(),&created,&exit,&kernel,&user))return 4;
    ULARGE_INTEGER ticks{};ticks.LowPart=created.dwLowDateTime;ticks.HighPart=created.dwHighDateTime;
    try{
        auto initial=state();if(initial["namedPresent"]||initial["listed"])throw std::runtime_error("probe unexpectedly preloaded");
        log({{"kind","ready"},{"pid",GetCurrentProcessId()},{"creationTimeTicks",std::to_string(ticks.QuadPart)},
            {"pointerWidth",sizeof(void*)},{"initialProbeState",initial},{"ucrtInitiallyLoaded",GetModuleHandleW(L"ucrtbase.dll")!=nullptr}});
        std::string line;while(std::getline(std::cin,line)){
            std::istringstream command(line);std::string op;command>>op;
            if(op=="h")log({{"kind","heartbeat"}});
            else if(op=="state")log(state());
            else if(op=="load"){
                if(owned)throw std::runtime_error("duplicate owned load");owned=LoadLibraryW(dllPath.c_str());
                if(!owned)throw std::runtime_error("owned load failed");
                callable=reinterpret_cast<Probe>(GetProcAddress(owned,"AnalyzerN5LifecycleProbe"));
                if(!callable)throw std::runtime_error("fixed probe export missing");
                oldBase=reinterpret_cast<std::uintptr_t>(owned);
                const auto* dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(owned);
                const auto* nt=reinterpret_cast<const IMAGE_NT_HEADERS*>(oldBase+dos->e_lfanew);oldSize=nt->OptionalHeader.SizeOfImage;
                log({{"kind","loaded"},{"base",oldBase},{"size",oldSize},{"exportAddress",reinterpret_cast<std::uintptr_t>(callable)},{"moduleState",state()}});
            }else if(op=="unload"){
                if(!owned)throw std::runtime_error("no owned load");callable=nullptr;
                const auto freed=FreeLibrary(owned);const auto error=GetLastError();owned=nullptr;
                auto observed=state();log({{"kind","unloaded"},{"freeLibrarySucceeded",freed!=FALSE},{"lastError",error},{"moduleState",observed}});
                if(!freed||observed["namedPresent"]||observed["addressPresent"]||observed["listed"]||observed["oldImageMapped"])
                    throw std::runtime_error("independent real unmap not confirmed");
            }else if(op=="call"){
                unsigned count=0,threads=0;std::string caller;command>>count>>threads>>caller;
                if(!callable||(count!=1&&count!=5&&count!=7)||(threads!=1&&threads!=4)||(caller!="a"&&caller!="b"&&caller!="both"))throw std::runtime_error("fixed call command invalid");
                std::barrier barrier(static_cast<std::ptrdiff_t>(threads));std::vector<std::thread> workers;
                for(unsigned t=0;t<threads;++t)workers.emplace_back([&]{barrier.arrive_and_wait();for(unsigned n=0;n<count;++n){
                    SetLastError(0x5a123456);auto value=(caller=="b"||(caller=="both"&&n%2))?callB():callA();auto error=GetLastError();
                    log({{"kind","call"},{"api","AnalyzerN5LifecycleProbe"},{"return",value},{"lastError",error},{"tid",GetCurrentThreadId()},
                        {"caller",caller=="both"?(n%2?"b":"a"):caller}});
                }});
                for(auto& worker:workers)worker.join();log({{"kind","complete"},{"actualCalls",count*threads},{"threads",threads},{"perThread",count}});
            }else if(op=="q"){
                if(owned){callable=nullptr;FreeLibrary(owned);owned=nullptr;}log({{"kind","natural_exit"},{"exitCode",0}});return 0;
            }else throw std::runtime_error("unknown fixed fixture command");
        }
    }catch(const std::exception& e){log({{"kind","error"},{"message",e.what()}});return 5;}
    return 6;
}
