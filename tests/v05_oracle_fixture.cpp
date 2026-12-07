#include <windows.h>
#include <nlohmann/json.hpp>
#include <string>
#include <filesystem>
using Json=nlohmann::json;
namespace {
bool g_startupCalled=false;
struct StartupProbe {
 StartupProbe(){
  SYSTEMTIME st{};
  GetLocalTime(&st);
  g_startupCalled=true;
 }
};
StartupProbe g_probe;
}
int wmain(int argc,wchar_t** argv){
 if(argc<2)return 2;
 const std::wstring mode=argv[1];
 if(mode==L"startup"){
  // Global constructor already invoked GetLocalTime before wmain()!
  Sleep(150);
  if(argc>=3){
   HANDLE f=CreateFileW(argv[2],GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
   if(f!=INVALID_HANDLE_VALUE){
    std::string body=Json({{"startupCalled",g_startupCalled},{"pid",GetCurrentProcessId()}}).dump()+"\n";
    DWORD w=0;WriteFile(f,body.data(),static_cast<DWORD>(body.size()),&w,nullptr);CloseHandle(f);
   }
  }
  return 0;
 }
 if(mode==L"burst"){
  if(argc!=4)return 2;
  HANDLE go=OpenEventW(SYNCHRONIZE,FALSE,argv[2]),end=OpenEventW(SYNCHRONIZE,FALSE,argv[3]);
  if(!go||!end)return 4;
  if(WaitForSingleObject(go,10000)!=WAIT_OBJECT_0)return 7;
  SYSTEMTIME st{};
  for(int i=0;i<50;++i)GetLocalTime(&st);
  WaitForSingleObject(end,5000);
  CloseHandle(go);CloseHandle(end);
  return 0;
 }
 if(mode==L"idle"){
  if(argc>=3){
   HANDLE ev=OpenEventW(EVENT_MODIFY_STATE,FALSE,argv[2]);
   if(ev){SetEvent(ev);CloseHandle(ev);}
  }
  SYSTEMTIME st{};GetLocalTime(&st);
  Sleep(30000);
  return 0;
 }
 if(mode==L"all10"){
  if(argc!=5)return 2;
  HANDLE go=OpenEventW(SYNCHRONIZE,FALSE,argv[2]),end=OpenEventW(SYNCHRONIZE,FALSE,argv[3]);
  HANDLE log=CreateFileW(argv[4],GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
  if(!go||!end||log==INVALID_HANDLE_VALUE)return 4;
  if(WaitForSingleObject(go,10000)!=WAIT_OBJECT_0)return 7;

  SYSTEMTIME st{},inSt{},outSt{};inSt.wYear=2026;inSt.wMonth=7;inSt.wDay=15;inSt.wHour=12;
  TIME_ZONE_INFORMATION tzi{};DYNAMIC_TIME_ZONE_INFORMATION dtzi{};
  FILETIME ftIn{},ftOut{};SystemTimeToFileTime(&inSt,&ftIn);

  // 15 direct calls from main EXE covering all 10 APIs (including null/non-null branches for IDs 3..7)
  GetLocalTime(&st);
  GetTimeZoneInformation(&tzi);
  GetDynamicTimeZoneInformation(&dtzi);
  SystemTimeToTzSpecificLocalTime(nullptr,&inSt,&outSt);
  SystemTimeToTzSpecificLocalTime(&tzi,&inSt,&outSt);
  GetTimeZoneInformationForYear(2026,nullptr,&tzi);
  GetTimeZoneInformationForYear(2026,&dtzi,&tzi);
  SystemTimeToTzSpecificLocalTimeEx(nullptr,&inSt,&outSt);
  SystemTimeToTzSpecificLocalTimeEx(&dtzi,&inSt,&outSt);
  TzSpecificLocalTimeToSystemTime(nullptr,&inSt,&outSt);
  TzSpecificLocalTimeToSystemTime(&tzi,&inSt,&outSt);
  TzSpecificLocalTimeToSystemTimeEx(nullptr,&inSt,&outSt);
  TzSpecificLocalTimeToSystemTimeEx(&dtzi,&inSt,&outSt);
  FileTimeToLocalFileTime(&ftIn,&ftOut);
  LocalFileTimeToFileTime(&ftOut,&ftIn);

  // Dynamic LoadLibrary of v05_caller_dll.dll to verify offline caller module attribution on late-loaded DLL
  wchar_t exePath[32768]{};DWORD n=GetModuleFileNameW(nullptr,exePath,32768);
  auto dllPath=(std::filesystem::path(std::wstring(exePath,n)).parent_path()/L"v05_caller_dll.dll").wstring();
  HMODULE mod=LoadLibraryW(dllPath.c_str());
  bool dllInvoked=false;
  if(mod){
   using Fn=void(WINAPI*)();
   auto fn=reinterpret_cast<Fn>(GetProcAddress(mod,"invokeTzFromDll"));
   if(fn){fn();dllInvoked=true;}
  }
  std::string body=Json({{"pid",GetCurrentProcessId()},{"dllInvoked",dllInvoked}}).dump()+"\n";
  DWORD w=0;WriteFile(log,body.data(),static_cast<DWORD>(body.size()),&w,nullptr);
  WaitForSingleObject(end,10000);
  if(mod)FreeLibrary(mod);
  CloseHandle(go);CloseHandle(end);CloseHandle(log);
  return dllInvoked?0:9;
 }
 return 2;
}
