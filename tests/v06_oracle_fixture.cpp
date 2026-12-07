#include <windows.h>
#include <string>

static void runRegistrySuite(){
 // 1. Whitelisted: HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation
 HKEY hTz=nullptr;
 if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",0,KEY_READ,&hTz)==ERROR_SUCCESS){
  wchar_t nameBuf[128]{};DWORD bytes=sizeof(nameBuf);DWORD type=0;
  RegQueryValueExW(hTz,L"TimeZoneKeyName",nullptr,&type,reinterpret_cast<LPBYTE>(nameBuf),&bytes);
  DWORD bias=0;bytes=sizeof(bias);
  RegQueryValueExA(hTz,"Bias",nullptr,&type,reinterpret_cast<LPBYTE>(&bias),&bytes);
  RegCloseKey(hTz);
 }
 // 2. Whitelisted: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones (parent -> child handle lineage)
 HKEY hRoot=nullptr;
 if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones",0,KEY_READ,&hRoot)==ERROR_SUCCESS){
  HKEY hUtc=nullptr;
  if(RegOpenKeyExW(hRoot,L"UTC",0,KEY_READ,&hUtc)==ERROR_SUCCESS){
   wchar_t stdBuf[128]{};DWORD bytes=sizeof(stdBuf);DWORD type=0;
   RegQueryValueExW(hUtc,L"Std",nullptr,&type,reinterpret_cast<LPBYTE>(stdBuf),&bytes);
   RegCloseKey(hUtc);
  }
  RegCloseKey(hRoot);
 }
 // 3. Whitelisted RegGetValueW direct query
 wchar_t gvBuf[128]{};DWORD gvBytes=sizeof(gvBuf);
 RegGetValueW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",L"TimeZoneKeyName",RRF_RT_REG_SZ,nullptr,gvBuf,&gvBytes);

 // 4. NON-WHITELISTED key (must NEVER appear in Analyzer output!)
 HKEY hOther=nullptr;
 if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",0,KEY_READ,&hOther)==ERROR_SUCCESS){
  wchar_t prodBuf[128]{};DWORD bytes=sizeof(prodBuf);DWORD type=0;
  RegQueryValueExW(hOther,L"ProductName",nullptr,&type,reinterpret_cast<LPBYTE>(prodBuf),&bytes);
  RegCloseKey(hOther);
 }
}

static void runApiSuite(){
 SYSTEMTIME st{};GetLocalTime(&st);
 DYNAMIC_TIME_ZONE_INFORMATION dtzi{};GetDynamicTimeZoneInformation(&dtzi);
 FILETIME ft{},lft{};GetSystemTimeAsFileTime(&ft);FileTimeToLocalFileTime(&ft,&lft);
}

int wmain(int argc,wchar_t** argv){
 const std::wstring mode=argc>=2?argv[1]:L"reg";
 if(mode==L"child-worker"){
  Sleep(40);
  runApiSuite();
  runRegistrySuite();
  Sleep(60);
  return 0;
 }
 if(mode==L"child"){
  Sleep(80);
  SYSTEMTIME st{};GetLocalTime(&st);
  wchar_t selfPath[32768]{};GetModuleFileNameW(nullptr,selfPath,32768);
  std::wstring cmd=std::wstring(L"\"")+selfPath+L"\" child-worker";
  STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
  if(CreateProcessW(selfPath,cmd.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&si,&pi)){
   WaitForSingleObject(pi.hProcess,4000);
   CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
  }
  Sleep(60);
  return 0;
 }
 // default "reg" or "x86"
 Sleep(60);
 runApiSuite();
 runRegistrySuite();
 Sleep(60);
 return 0;
}
