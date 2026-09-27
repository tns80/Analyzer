#include <windows.h>
#include <string>
#include <fstream>
#include <filesystem>
// Controlled test program only. These launch/load calls are not linked into Analyzer.
int wmain(int argc,wchar_t** argv){
 unsigned duration=15000,depth=0,shortMs=0,unloadMs=0;std::wstring log;
 for(int i=1;i+1<argc;i+=2){std::wstring a=argv[i];if(a==L"--duration")duration=std::stoul(argv[i+1]);else if(a==L"--depth")depth=std::stoul(argv[i+1]);else if(a==L"--short")shortMs=std::stoul(argv[i+1]);else if(a==L"--unload")unloadMs=std::stoul(argv[i+1]);else if(a==L"--log")log=argv[i+1];else return 2;}
 wchar_t own[32768]{};GetModuleFileNameW(nullptr,own,32768);auto dir=std::filesystem::path(own).parent_path();
 auto dll=dir/L"Qt6Core.dll";HMODULE module=LoadLibraryExW(dll.c_str(),nullptr,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);if(!module)return 3;
 auto spawn=[&](unsigned d,unsigned ms){std::wstring args=L"\""+std::wstring(own)+L"\" --duration "+std::to_wstring(ms)+L" --depth "+std::to_wstring(d)+L" --log \""+log+L"\"";STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};if(!CreateProcessW(own,args.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&pi))return false;CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return true;};
 if(depth&&!spawn(depth-1,duration))return 4;if(shortMs&&!spawn(0,shortMs))return 5;
 FILETIME c{},e{},k{},u{};GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u);
 if(!log.empty()){std::ofstream f(std::filesystem::path(log)/(std::to_wstring(GetCurrentProcessId())+L".ready"));f<<GetCurrentProcessId()<<" "<<((uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime);}
 if(unloadMs&&unloadMs<duration){Sleep(unloadMs);FreeLibrary(module);module=nullptr;Sleep(duration-unloadMs);}else Sleep(duration);
 if(module)FreeLibrary(module);return 0;
}
