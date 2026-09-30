// Owned fixture only. Its normal child creation, IPC and API calls never enter Analyzer.
#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <nlohmann/json.hpp>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>
#include <vector>
using Json=nlohmann::json;
namespace fs=std::filesystem;
std::string utf8(const std::wstring& text) {
    const auto size=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),nullptr,0,nullptr,nullptr);
    if(!size)throw std::runtime_error("UTF8 path");std::string out(size,'\0');
    WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),out.data(),size,nullptr,nullptr);return out;
}
int fixtureMain(int argc,wchar_t** argv) {
    if(argc!=6)return 2;
    const fs::path directory=argv[1];const std::wstring run=argv[2],role=argv[3];
    const unsigned depth=std::stoul(argv[4]),fanout=std::stoul(argv[5]);
    if(depth>3 || fanout>17 || run.size()!=32)return 2;
    const auto pid=GetCurrentProcessId();std::wstring path(32768,L'\0');DWORD size=static_cast<DWORD>(path.size());
    if(!QueryFullProcessImageNameW(GetCurrentProcess(),0,path.data(),&size))return 3;path.resize(size);
    FILETIME created{},exit{},kernel{},user{};
    if(!GetProcessTimes(GetCurrentProcess(),&created,&exit,&kernel,&user))return 3;
    DWORD parent=0;HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(snapshot==INVALID_HANDLE_VALUE)return 3;PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
    if(Process32FirstW(snapshot,&entry))do{if(entry.th32ProcessID==pid){parent=entry.th32ParentProcessID;break;}}while(Process32NextW(snapshot,&entry));CloseHandle(snapshot);
    std::ofstream log(directory/(std::to_wstring(pid)+L".jsonl"),std::ios::binary);
    auto emit=[&](const Json& data){log<<data.dump()<<'\n';log.flush();if(!log)throw std::runtime_error("oracle output");};
    emit({{"kind","ready"},{"pid",pid},{"parentPid",parent},{"role",utf8(role)},{"path",utf8(path)},
          {"creationTimeTicks",std::to_string((std::uint64_t(created.dwHighDateTime)<<32)|created.dwLowDateTime)},
          {"architecture",sizeof(void*)==8?"x64":"x86"},{"independentOracle","owned source / current-process Windows identity"}});
    std::vector<HANDLE> children;
    auto spawn=[&](const std::wstring& childRole,unsigned childDepth,unsigned childFanout) {
        const auto own=fs::path(path);
        const auto other=own.parent_path()/(own.filename()==L"trace_tree_fixture.exe"?L"trace_tree_child.exe":L"trace_tree_fixture.exe");
        auto args=L"\""+other.wstring()+L"\" \""+directory.wstring()+L"\" "+run+L" "+childRole+L" "+std::to_wstring(childDepth)+L" "+std::to_wstring(childFanout);
        STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION info{};
        if(!CreateProcessW(other.c_str(),args.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&info))throw std::runtime_error("owned child creation");
        CloseHandle(info.hThread);children.push_back(info.hProcess);
        emit({{"kind","spawned"},{"pid",pid},{"childPid",info.dwProcessId},{"role",utf8(childRole)}});
        return info.dwProcessId;
    };
    if(role==L"holder"){spawn(L"root",depth,fanout);spawn(L"sibling",0,0);}
    else if(depth)spawn(role+L"-child",depth-1,0);
    for(unsigned i=0;i<fanout && role!=L"holder";++i)spawn(L"leaf"+std::to_wstring(i),0,0);
    std::atomic<bool> quit=false;std::atomic<unsigned> heartbeat=0;
    std::thread beat([&]{while(!quit){++heartbeat;Sleep(10);}});
    const auto name=L"\\\\.\\pipe\\analyzer-n7-"+run+L"-"+std::to_wstring(pid);
    unsigned calls=0;bool okay=true,finished=false;
    while(!finished) {
        HANDLE pipe=CreateNamedPipeW(name.c_str(),PIPE_ACCESS_DUPLEX,PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1,4096,4096,0,nullptr);
        if(pipe==INVALID_HANDLE_VALUE){okay=false;break;}
        if(!ConnectNamedPipe(pipe,nullptr) && GetLastError()!=ERROR_PIPE_CONNECTED){CloseHandle(pipe);okay=false;break;}
        char text[256]{};DWORD bytes=0;
        if(!ReadFile(pipe,text,sizeof(text)-1,&bytes,nullptr) || !bytes){DisconnectNamedPipe(pipe);CloseHandle(pipe);continue;}
        std::istringstream input(std::string(text,bytes));std::string command;input>>command;Json response;
        if(command=="g") {
            unsigned count=0;input>>count;if(count!=1 && count!=7){okay=false;response={{"kind","invalid"}};}
            else {
                SYSTEMTIME value{};DWORD error=0;
                for(unsigned i=0;i<count;++i){SetLastError(0x5a123456);GetLocalTime(&value);error=GetLastError();++calls;}
                response={{"kind","call"},{"pid",pid},{"tid",GetCurrentThreadId()},{"actualCalls",count},{"totalCalls",calls},
                    {"lastError",error},{"year",value.wYear},{"month",value.wMonth},{"day",value.wDay}};
            }
        } else if(command=="h")response={{"kind","heartbeat"},{"pid",pid},{"value",heartbeat.load()},{"totalCalls",calls}};
        else if(command=="spawn")response={{"kind","lateChild"},{"pid",pid},{"childPid",spawn(L"late",0,0)}};
        else if(command=="q"){response={{"kind","exit"},{"pid",pid},{"exitCode",0}};finished=true;}
        else {okay=false;response={{"kind","invalid"}};}
        emit(response);const auto message=response.dump()+"\n";DWORD written=0;
        if(!WriteFile(pipe,message.data(),static_cast<DWORD>(message.size()),&written,nullptr) || written!=message.size())okay=false;
        FlushFileBuffers(pipe);DisconnectNamedPipe(pipe);CloseHandle(pipe);
    }
    quit=true;beat.join();
    // A normal non-root parent may exit while its independently controlled child
    // remains alive. Closing our handle never kills/waits for the other process.
    for(const auto child:children){DWORD code=0;if(!GetExitCodeProcess(child,&code)||(code!=0 && code!=STILL_ACTIVE))okay=false;CloseHandle(child);}
    emit({{"kind","naturalExit"},{"pid",pid},{"exitCode",okay?0:4},{"actualCalls",calls}});
    return okay?0:4;
}
// No window is created. GUI subsystem avoids implicit console companion processes;
// it does not filter/alter product candidate selection or replace any profile API.
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR,int) {
    int argc=0;auto* argv=CommandLineToArgvW(GetCommandLineW(),&argc);
    if(!argv)return 2;const auto code=fixtureMain(argc,argv);LocalFree(argv);return code;
}
