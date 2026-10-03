// INTERNAL no-target diagnostic only. Not linked into Analyzer/worker/dist.
// Launches only the fixed owned admission test and fixed Ready filter.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <sstream>
#include <nlohmann/json.hpp>
using Json=nlohmann::json;
int wmain(int argc,wchar_t** argv) {
    if(argc!=3 && argc!=4)return 2;
    const std::filesystem::path root=argv[1],out=argv[2];
    const auto exe=argc==3?root/L"build/v0.3/n9-fixture-recovery-20261003-01/build-08/Release/trace_report_admission_tests.exe":root/L"build/n9-ready-symbol-diagnostic-02/trace_report_admission_tests.exe";
    std::ofstream log(out/L"debug-events.jsonl",std::ios::binary);
    const auto write=[&](Json j){log<<j.dump()<<'\n';log.flush();};
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
    HANDLE output=CreateFileW((out/L"tests.xml").c_str(),GENERIC_WRITE,0,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    HANDLE error=CreateFileW((out/L"stderr.log").c_str(),GENERIC_WRITE,0,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    HANDLE input=CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,nullptr);
    STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdInput=input;si.hStdOutput=output;si.hStdError=error;
    PROCESS_INFORMATION pi{};
    std::wstring cmd=L"\""+exe.wstring()+L"\" --no-colors --reporters=xml --no-path-filenames --test-case=\"*Ready allocation preview exceptions*\"";
    if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,DEBUG_ONLY_THIS_PROCESS|DETACHED_PROCESS,nullptr,root.c_str(),&si,&pi)){write({{"createError",GetLastError()}});return 3;}
    DebugSetProcessKillOnExit(FALSE); // Never kill the owned test on a diagnostic helper error.
    write({{"kind","START"},{"pid",pi.dwProcessId},{"binary",exe.string()},{"filter","*Ready allocation preview exceptions*"}});
    SymSetOptions(SYMOPT_LOAD_LINES|SYMOPT_UNDNAME|SYMOPT_DEFERRED_LOADS|SYMOPT_FAIL_CRITICAL_ERRORS|SYMOPT_NO_PROMPTS|SYMOPT_DISABLE_SYMSRV_AUTODETECT);
    SymInitializeW(pi.hProcess,exe.parent_path().c_str(),FALSE);
    std::map<DWORD,HANDLE> threads;
    bool done=false;unsigned captures=0;const auto deadline=GetTickCount64()+60000;
    while(!done && GetTickCount64()<deadline){
        DEBUG_EVENT ev{};if(!WaitForDebugEvent(&ev,1000)){if(GetLastError()!=ERROR_SEM_TIMEOUT)write({{"waitError",GetLastError()}});continue;}
        DWORD continuation=DBG_CONTINUE;
        switch(ev.dwDebugEventCode){
        case CREATE_PROCESS_DEBUG_EVENT:{
            threads[ev.dwThreadId]=ev.u.CreateProcessInfo.hThread;
            SymLoadModuleExW(pi.hProcess,ev.u.CreateProcessInfo.hFile,exe.c_str(),nullptr,reinterpret_cast<DWORD64>(ev.u.CreateProcessInfo.lpBaseOfImage),0,nullptr,0);
            if(ev.u.CreateProcessInfo.hFile)CloseHandle(ev.u.CreateProcessInfo.hFile);break;}
        case CREATE_THREAD_DEBUG_EVENT:threads[ev.dwThreadId]=ev.u.CreateThread.hThread;break;
        case EXIT_THREAD_DEBUG_EVENT:if(threads.contains(ev.dwThreadId)){CloseHandle(threads.at(ev.dwThreadId));threads.erase(ev.dwThreadId);}break;
        case LOAD_DLL_DEBUG_EVENT:{
            wchar_t path[32768]{};
            if(ev.u.LoadDll.hFile)GetFinalPathNameByHandleW(ev.u.LoadDll.hFile,path,32768,FILE_NAME_NORMALIZED);
            std::wstring clean=path;if(clean.starts_with(LR"(\\?\)"))clean.erase(0,4);
            const auto loaded=SymLoadModuleExW(pi.hProcess,ev.u.LoadDll.hFile,clean.empty()?nullptr:clean.c_str(),nullptr,reinterpret_cast<DWORD64>(ev.u.LoadDll.lpBaseOfDll),0,nullptr,0);
            write({{"kind","MODULE"},{"path",std::filesystem::path(clean).string()},{"base",reinterpret_cast<DWORD64>(ev.u.LoadDll.lpBaseOfDll)},{"symbolsLoaded",loaded},{"error",loaded?0:GetLastError()}});
            if(ev.u.LoadDll.hFile)CloseHandle(ev.u.LoadDll.hFile);break;}
        case UNLOAD_DLL_DEBUG_EVENT:SymUnloadModule64(pi.hProcess,reinterpret_cast<DWORD64>(ev.u.UnloadDll.lpBaseOfDll));break;
        case EXCEPTION_DEBUG_EVENT:{
            const auto& x=ev.u.Exception.ExceptionRecord;
            const bool initial=x.ExceptionCode==EXCEPTION_BREAKPOINT;
            continuation=initial?DBG_CONTINUE:DBG_EXCEPTION_NOT_HANDLED;
            if(x.ExceptionCode==EXCEPTION_ACCESS_VIOLATION || (!ev.u.Exception.dwFirstChance && !initial)){
                Json j={{"kind","FAULT"},{"code",x.ExceptionCode},{"firstChance",ev.u.Exception.dwFirstChance},{"thread",ev.dwThreadId},{"ip",reinterpret_cast<DWORD64>(x.ExceptionAddress)},{"exceptionParameters",Json::array()},{"stack",Json::array()}};
                for(DWORD i=0;i<x.NumberParameters;++i)j["exceptionParameters"].push_back(x.ExceptionInformation[i]);
                CONTEXT ctx{};ctx.ContextFlags=CONTEXT_ALL;auto th=threads.at(ev.dwThreadId);
                if(GetThreadContext(th,&ctx)){
                    j["registers"]={{"rip",ctx.Rip},{"rsp",ctx.Rsp},{"rbp",ctx.Rbp},{"rax",ctx.Rax},{"rcx",ctx.Rcx},{"rdx",ctx.Rdx},{"r8",ctx.R8},{"r9",ctx.R9}};
                    const CONTEXT original=ctx;STACKFRAME64 stack{};stack.AddrPC={ctx.Rip,0,AddrModeFlat};stack.AddrStack={ctx.Rsp,0,AddrModeFlat};stack.AddrFrame={ctx.Rbp,0,AddrModeFlat};
                    for(unsigned i=0;i<48 && stack.AddrPC.Offset;++i){
                        const DWORD64 a=stack.AddrPC.Offset;Json f={{"address",a}};DWORD64 displacement=0;
                        alignas(SYMBOL_INFO) char storage[sizeof(SYMBOL_INFO)+MAX_SYM_NAME]{};auto symbol=reinterpret_cast<SYMBOL_INFO*>(storage);symbol->SizeOfStruct=sizeof(SYMBOL_INFO);symbol->MaxNameLen=MAX_SYM_NAME;
                        if(SymFromAddr(pi.hProcess,a,&displacement,symbol)){f["symbol"]=symbol->Name;f["displacement"]=displacement;}
                        IMAGEHLP_MODULE64 module{};module.SizeOfStruct=sizeof(module);
                        if(SymGetModuleInfo64(pi.hProcess,a,&module)){f["module"]=module.ImageName;f["moduleBase"]=module.BaseOfImage;f["rva"]=a-module.BaseOfImage;}
                        IMAGEHLP_LINE64 line{};line.SizeOfStruct=sizeof(line);DWORD offset=0;
                        if(SymGetLineFromAddr64(pi.hProcess,a,&offset,&line)){f["source"]=line.FileName;f["line"]=line.LineNumber;}
                        j["stack"].push_back(f);
                        if(!StackWalk64(IMAGE_FILE_MACHINE_AMD64,pi.hProcess,th,&stack,&ctx,nullptr,SymFunctionTableAccess64,SymGetModuleBase64,nullptr))break;
                    }
                    const auto dump=root/L"build/n9-ready-crash-diagnostic"/((argc==3?L"original-":L"stack-")+std::to_wstring(++captures)+L".dmp");
                    HANDLE file=CreateFileW(dump.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,0,nullptr);
                    CONTEXT dumpContext=original;EXCEPTION_RECORD er=x;EXCEPTION_POINTERS ep{&er,&dumpContext};MINIDUMP_EXCEPTION_INFORMATION info{ev.dwThreadId,&ep,FALSE};
                    const BOOL wrote=MiniDumpWriteDump(pi.hProcess,pi.dwProcessId,file,static_cast<MINIDUMP_TYPE>(MiniDumpWithIndirectlyReferencedMemory|MiniDumpWithThreadInfo),&info,nullptr,nullptr);
                    j["dumpPath"]=dump.string();j["dumpWritten"]=wrote!=FALSE;if(!wrote)j["dumpError"]=GetLastError();CloseHandle(file);
                }else j["contextError"]=GetLastError();
                write(j);
            }break;}
        case OUTPUT_DEBUG_STRING_EVENT:{
            char text[4096]{};SIZE_T read=0;const auto& d=ev.u.DebugString;
            if(!d.fUnicode && ReadProcessMemory(pi.hProcess,d.lpDebugStringData,text,(std::min)(sizeof(text)-1,static_cast<size_t>(d.nDebugStringLength)),&read)){
                Json j={{"kind","DEBUG_STRING"},{"text",text},{"resolved",Json::array()}};std::istringstream in(text);std::string tag;unsigned long long failed=0;long long ordinal=0;
                in>>tag>>failed>>ordinal;
                if(tag=="ALLOCSTACK"){DWORD64 a=0;while(in>>std::hex>>a){Json f={{"address",a}};DWORD64 displacement=0;
                    alignas(SYMBOL_INFO) char storage[sizeof(SYMBOL_INFO)+MAX_SYM_NAME]{};auto symbol=reinterpret_cast<SYMBOL_INFO*>(storage);symbol->SizeOfStruct=sizeof(SYMBOL_INFO);symbol->MaxNameLen=MAX_SYM_NAME;
                    if(SymFromAddr(pi.hProcess,a,&displacement,symbol)){f["symbol"]=symbol->Name;f["displacement"]=displacement;}else f["symbolError"]=GetLastError();
                    IMAGEHLP_LINE64 line{};line.SizeOfStruct=sizeof(line);DWORD offset=0;if(SymGetLineFromAddr64(pi.hProcess,a,&offset,&line)){f["source"]=line.FileName;f["line"]=line.LineNumber;}
                    j["resolved"].push_back(f);
                }}write(j);
            }break;}
        case EXIT_PROCESS_DEBUG_EVENT:write({{"kind","EXIT"},{"exitCode",ev.u.ExitProcess.dwExitCode}});done=true;break;
        }
        if(!ContinueDebugEvent(ev.dwProcessId,ev.dwThreadId,continuation)){write({{"continueError",GetLastError()}});break;}
    }
    if(!done){write({{"kind","OBSERVATION_TIMEOUT"}});DebugActiveProcessStop(pi.dwProcessId);}
    for(const auto& [id,h]:threads)CloseHandle(h);
    SymCleanup(pi.hProcess);CloseHandle(pi.hThread);CloseHandle(pi.hProcess);CloseHandle(output);CloseHandle(error);CloseHandle(input);
    return done?0:4;
}
