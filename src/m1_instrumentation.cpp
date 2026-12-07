#include "m1_reg_hooks.h"
#include "m1_build_identity.h"
#include <detours.h>
#include <intrin.h>
namespace {
analyzer::m1::Shared* shared=nullptr;
analyzer::m1::RegLineageTable regTable;
analyzer::m1::Payload selfPayload{};
HANDLE retainedMapHandle=nullptr;
char selfDllPathAnsi[1024]{};
DWORD selfPid=0;
std::uint64_t selfCreation=0;
DWORD selfArch=
#if defined(_M_AMD64)
 IMAGE_FILE_MACHINE_AMD64;
#elif defined(_M_IX86)
 IMAGE_FILE_MACHINE_I386;
#else
 0;
#endif

decltype(&GetLocalTime) originalGetLocalTime=nullptr;
decltype(&GetTimeZoneInformation) originalGetTimeZoneInformation=nullptr;
decltype(&GetDynamicTimeZoneInformation) originalGetDynamicTimeZoneInformation=nullptr;
decltype(&SystemTimeToTzSpecificLocalTime) originalSystemTimeToTzSpecificLocalTime=nullptr;
decltype(&GetTimeZoneInformationForYear) originalGetTimeZoneInformationForYear=nullptr;
decltype(&SystemTimeToTzSpecificLocalTimeEx) originalSystemTimeToTzSpecificLocalTimeEx=nullptr;
decltype(&TzSpecificLocalTimeToSystemTime) originalTzSpecificLocalTimeToSystemTime=nullptr;
decltype(&TzSpecificLocalTimeToSystemTimeEx) originalTzSpecificLocalTimeToSystemTimeEx=nullptr;
decltype(&FileTimeToLocalFileTime) originalFileTimeToLocalFileTime=nullptr;
decltype(&LocalFileTimeToFileTime) originalLocalFileTimeToFileTime=nullptr;

decltype(&RegOpenKeyExW) originalRegOpenKeyExW=nullptr;
decltype(&RegOpenKeyExA) originalRegOpenKeyExA=nullptr;
decltype(&RegQueryValueExW) originalRegQueryValueExW=nullptr;
decltype(&RegQueryValueExA) originalRegQueryValueExA=nullptr;
decltype(&RegGetValueW) originalRegGetValueW=nullptr;
decltype(&RegGetValueA) originalRegGetValueA=nullptr;
decltype(&RegCloseKey) originalRegCloseKey=nullptr;

decltype(&CreateProcessW) originalCreateProcessW=nullptr;
decltype(&CreateProcessA) originalCreateProcessA=nullptr;
thread_local std::uint32_t g_cpDepth=0;

__declspec(noinline) void WINAPI observedGetLocalTime(LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 analyzer::m1::callGetLocalTime(shared,originalGetLocalTime,output,caller,selfPid,selfCreation);
}
__declspec(noinline) DWORD WINAPI observedGetTimeZoneInformation(LPTIME_ZONE_INFORMATION output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callGetTimeZoneInformation(shared,originalGetTimeZoneInformation,output,caller,selfPid,selfCreation);
}
__declspec(noinline) DWORD WINAPI observedGetDynamicTimeZoneInformation(PDYNAMIC_TIME_ZONE_INFORMATION output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callGetDynamicTimeZoneInformation(shared,originalGetDynamicTimeZoneInformation,output,caller,selfPid,selfCreation);
}
__declspec(noinline) BOOL WINAPI observedSystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callSystemTimeToTzSpecificLocalTime(shared,originalSystemTimeToTzSpecificLocalTime,timezone,input,output,caller,selfPid,selfCreation);
}
__declspec(noinline) BOOL WINAPI observedGetTimeZoneInformationForYear(USHORT year,PDYNAMIC_TIME_ZONE_INFORMATION dynamicTz,LPTIME_ZONE_INFORMATION output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callGetTimeZoneInformationForYear(shared,originalGetTimeZoneInformationForYear,year,dynamicTz,output,caller,selfPid,selfCreation);
}
__declspec(noinline) BOOL WINAPI observedSystemTimeToTzSpecificLocalTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callSystemTimeToTzSpecificLocalTimeEx(shared,originalSystemTimeToTzSpecificLocalTimeEx,timezone,input,output,caller,selfPid,selfCreation);
}
__declspec(noinline) BOOL WINAPI observedTzSpecificLocalTimeToSystemTime(const TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callTzSpecificLocalTimeToSystemTime(shared,originalTzSpecificLocalTimeToSystemTime,timezone,input,output,caller,selfPid,selfCreation);
}
__declspec(noinline) BOOL WINAPI observedTzSpecificLocalTimeToSystemTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callTzSpecificLocalTimeToSystemTimeEx(shared,originalTzSpecificLocalTimeToSystemTimeEx,timezone,input,output,caller,selfPid,selfCreation);
}
__declspec(noinline) BOOL WINAPI observedFileTimeToLocalFileTime(const FILETIME* input,LPFILETIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callFileTimeToLocalFileTime(shared,originalFileTimeToLocalFileTime,input,output,caller,selfPid,selfCreation);
}
__declspec(noinline) BOOL WINAPI observedLocalFileTimeToFileTime(const FILETIME* input,LPFILETIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callLocalFileTimeToFileTime(shared,originalLocalFileTimeToFileTime,input,output,caller,selfPid,selfCreation);
}

__declspec(noinline) LSTATUS APIENTRY observedRegOpenKeyExW(HKEY hKey,LPCWSTR lpSubKey,DWORD ulOptions,REGSAM samDesired,PHKEY phkResult){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRegOpenKeyExW(shared,regTable,originalRegOpenKeyExW,hKey,lpSubKey,ulOptions,samDesired,phkResult,caller,selfPid,selfCreation);
}
__declspec(noinline) LSTATUS APIENTRY observedRegOpenKeyExA(HKEY hKey,LPCSTR lpSubKey,DWORD ulOptions,REGSAM samDesired,PHKEY phkResult){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRegOpenKeyExA(shared,regTable,originalRegOpenKeyExA,hKey,lpSubKey,ulOptions,samDesired,phkResult,caller,selfPid,selfCreation);
}
__declspec(noinline) LSTATUS APIENTRY observedRegQueryValueExW(HKEY hKey,LPCWSTR lpValueName,LPDWORD lpReserved,LPDWORD lpType,LPBYTE lpData,LPDWORD lpcbData){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRegQueryValueExW(shared,regTable,originalRegQueryValueExW,hKey,lpValueName,lpReserved,lpType,lpData,lpcbData,caller,selfPid,selfCreation);
}
__declspec(noinline) LSTATUS APIENTRY observedRegQueryValueExA(HKEY hKey,LPCSTR lpValueName,LPDWORD lpReserved,LPDWORD lpType,LPBYTE lpData,LPDWORD lpcbData){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRegQueryValueExA(shared,regTable,originalRegQueryValueExA,hKey,lpValueName,lpReserved,lpType,lpData,lpcbData,caller,selfPid,selfCreation);
}
__declspec(noinline) LSTATUS APIENTRY observedRegGetValueW(HKEY hKey,LPCWSTR lpSubKey,LPCWSTR lpValue,DWORD dwFlags,LPDWORD pdwType,PVOID pvData,LPDWORD pcbData){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRegGetValueW(shared,regTable,originalRegGetValueW,hKey,lpSubKey,lpValue,dwFlags,pdwType,pvData,pcbData,caller,selfPid,selfCreation);
}
__declspec(noinline) LSTATUS APIENTRY observedRegGetValueA(HKEY hKey,LPCSTR lpSubKey,LPCSTR lpValue,DWORD dwFlags,LPDWORD pdwType,PVOID pvData,LPDWORD pcbData){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRegGetValueA(shared,regTable,originalRegGetValueA,hKey,lpSubKey,lpValue,dwFlags,pdwType,pvData,pcbData,caller,selfPid,selfCreation);
}
__declspec(noinline) LSTATUS APIENTRY observedRegCloseKey(HKEY hKey){
 return analyzer::m1::callRegCloseKey(regTable,originalRegCloseKey,hKey);
}

bool propagateToChild(HANDLE hProcess,DWORD childPid) noexcept {
 using namespace analyzer::m1;
 if(!shared||!retainedMapHandle||!selfDllPathAnsi[0])return false;
 if(read32(&shared->gate)!=1)return false;
 atomicInc64(&shared->childAttempted);
 // Check same-architecture before attempting in-process DetourUpdateProcessWithDll (fail open on cross-bitness).
 USHORT procMachine=0,nativeMachine=0;
 if(IsWow64Process2(hProcess,&procMachine,&nativeMachine)){
  const DWORD childArch=procMachine==IMAGE_FILE_MACHINE_UNKNOWN?nativeMachine:procMachine;
  if(childArch!=selfArch){atomicInc64(&shared->childSkipped);return false;}
 }
 FILETIME c{},x{},k{},u{};
 if(!GetProcessTimes(hProcess,&c,&x,&k,&u)){atomicInc64(&shared->childSkipped);return false;}
 const auto childCreation=(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime;
 const LONG idx=InterlockedIncrement(&shared->processCount)-1;
 if(idx<1||static_cast<DWORD>(idx)>=maxTrackedProcesses){
  atomicInc64(&shared->childSkipped);
  return false;
 }
 LPCSTR dll=selfDllPathAnsi;
 if(!DetourUpdateProcessWithDll(hProcess,&dll,1)){
  atomicInc64(&shared->childSkipped);
  return false;
 }
 HANDLE childMap=nullptr;
 if(!DuplicateHandle(GetCurrentProcess(),retainedMapHandle,hProcess,&childMap,0,FALSE,DUPLICATE_SAME_ACCESS)){
  atomicInc64(&shared->childSkipped);
  return false;
 }
 Payload cp=selfPayload;
 cp.pid=childPid;
 cp.creation=childCreation;
 cp.mappingHandle=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(childMap));
 cp.flags|=payloadFlagOpenOnReady;
 auto& rec=shared->processes[idx];
 rec.pid=childPid;rec.parentPid=selfPid;rec.creation=childCreation;rec.arch=selfArch;
 rec.hookError=0;rec.hookedApiMask=0;rec.hookedRegMask=0;rec.startupOpened=0;
 InterlockedExchange(&rec.ready,0);
 if(!DetourCopyPayloadToProcess(hProcess,payloadGuid,&cp,sizeof(cp))){
  rec.pid=0;rec.creation=0;
  atomicInc64(&shared->childSkipped);
  return false;
 }
 atomicInc64(&shared->childSucceeded);
 return true;
}

__declspec(noinline) BOOL WINAPI observedCreateProcessW(LPCWSTR app,LPWSTR cmd,LPSECURITY_ATTRIBUTES pa,LPSECURITY_ATTRIBUTES ta,BOOL inherit,DWORD flags,LPVOID env,LPCWSTR cwd,LPSTARTUPINFOW si,LPPROCESS_INFORMATION pi){
 if(g_cpDepth++!=0||!shared||!retainedMapHandle){
  const BOOL ok=originalCreateProcessW(app,cmd,pa,ta,inherit,flags,env,cwd,si,pi);
  --g_cpDepth;return ok;
 }
 const bool callerSuspended=(flags&CREATE_SUSPENDED)!=0;
 PROCESS_INFORMATION localPi{};
 LPPROCESS_INFORMATION targetPi=pi?pi:&localPi;
 const BOOL ok=originalCreateProcessW(app,cmd,pa,ta,inherit,flags|CREATE_SUSPENDED,env,cwd,si,targetPi);
 const DWORD saved=GetLastError();
 if(ok){
  propagateToChild(targetPi->hProcess,targetPi->dwProcessId);
  if(!callerSuspended)ResumeThread(targetPi->hThread);
  if(!pi){CloseHandle(localPi.hThread);CloseHandle(localPi.hProcess);}
 }
 --g_cpDepth;
 SetLastError(saved);
 return ok;
}
__declspec(noinline) BOOL WINAPI observedCreateProcessA(LPCSTR app,LPSTR cmd,LPSECURITY_ATTRIBUTES pa,LPSECURITY_ATTRIBUTES ta,BOOL inherit,DWORD flags,LPVOID env,LPCSTR cwd,LPSTARTUPINFOA si,LPPROCESS_INFORMATION pi){
 if(g_cpDepth++!=0||!shared||!retainedMapHandle){
  const BOOL ok=originalCreateProcessA(app,cmd,pa,ta,inherit,flags,env,cwd,si,pi);
  --g_cpDepth;return ok;
 }
 const bool callerSuspended=(flags&CREATE_SUSPENDED)!=0;
 PROCESS_INFORMATION localPi{};
 LPPROCESS_INFORMATION targetPi=pi?pi:&localPi;
 const BOOL ok=originalCreateProcessA(app,cmd,pa,ta,inherit,flags|CREATE_SUSPENDED,env,cwd,si,targetPi);
 const DWORD saved=GetLastError();
 if(ok){
  propagateToChild(targetPi->hProcess,targetPi->dwProcessId);
  if(!callerSuspended)ResumeThread(targetPi->hThread);
  if(!pi){CloseHandle(localPi.hThread);CloseHandle(localPi.hProcess);}
 }
 --g_cpDepth;
 SetLastError(saved);
 return ok;
}

static_assert(std::is_same_v<decltype(&observedGetLocalTime),decltype(&GetLocalTime)>);
static_assert(std::is_same_v<decltype(&observedGetTimeZoneInformation),decltype(&GetTimeZoneInformation)>);
static_assert(std::is_same_v<decltype(&observedGetDynamicTimeZoneInformation),decltype(&GetDynamicTimeZoneInformation)>);
static_assert(std::is_same_v<decltype(&observedSystemTimeToTzSpecificLocalTime),decltype(&SystemTimeToTzSpecificLocalTime)>);
static_assert(std::is_same_v<decltype(&observedGetTimeZoneInformationForYear),decltype(&GetTimeZoneInformationForYear)>);
static_assert(std::is_same_v<decltype(&observedSystemTimeToTzSpecificLocalTimeEx),decltype(&SystemTimeToTzSpecificLocalTimeEx)>);
static_assert(std::is_same_v<decltype(&observedTzSpecificLocalTimeToSystemTime),decltype(&TzSpecificLocalTimeToSystemTime)>);
static_assert(std::is_same_v<decltype(&observedTzSpecificLocalTimeToSystemTimeEx),decltype(&TzSpecificLocalTimeToSystemTimeEx)>);
static_assert(std::is_same_v<decltype(&observedFileTimeToLocalFileTime),decltype(&FileTimeToLocalFileTime)>);
static_assert(std::is_same_v<decltype(&observedLocalFileTimeToFileTime),decltype(&LocalFileTimeToFileTime)>);
static_assert(std::is_same_v<decltype(&observedRegOpenKeyExW),decltype(&RegOpenKeyExW)>);
static_assert(std::is_same_v<decltype(&observedRegOpenKeyExA),decltype(&RegOpenKeyExA)>);
static_assert(std::is_same_v<decltype(&observedRegQueryValueExW),decltype(&RegQueryValueExW)>);
static_assert(std::is_same_v<decltype(&observedRegQueryValueExA),decltype(&RegQueryValueExA)>);
static_assert(std::is_same_v<decltype(&observedRegGetValueW),decltype(&RegGetValueW)>);
static_assert(std::is_same_v<decltype(&observedRegGetValueA),decltype(&RegGetValueA)>);
static_assert(std::is_same_v<decltype(&observedRegCloseKey),decltype(&RegCloseKey)>);
static_assert(std::is_same_v<decltype(&observedCreateProcessW),decltype(&CreateProcessW)>);
static_assert(std::is_same_v<decltype(&observedCreateProcessA),decltype(&CreateProcessA)>);

PVOID resolveExport(HMODULE primary,HMODULE fallback,const char* name){
 FARPROC p=primary?GetProcAddress(primary,name):nullptr;
 if(!p&&fallback)p=GetProcAddress(fallback,name);
 return reinterpret_cast<PVOID>(p);
}
}
BOOL WINAPI DllMain(HINSTANCE self,DWORD reason,LPVOID){
 using namespace analyzer::m1;
 if(reason==DLL_PROCESS_DETACH){
  if(retainedMapHandle){CloseHandle(retainedMapHandle);retainedMapHandle=nullptr;}
  return TRUE;
 }
 if(reason!=DLL_PROCESS_ATTACH)return TRUE;
 if(DetourIsHelperProcess())return TRUE;
 DetourRestoreAfterWith();
 DWORD bytes=0;const auto* p=static_cast<const Payload*>(DetourFindPayloadEx(payloadGuid,&bytes));
 if(!p||bytes!=sizeof(Payload)||p->magic!=magic||p->version!=version)return FALSE;
 if(p->pid!=GetCurrentProcessId()||strcmp(p->buildId,M1_BUILD_ID)||strcmp(p->profile,profileId))return FALSE;
 FILETIME c{},x{},k{},u{};if(!GetProcessTimes(GetCurrentProcess(),&c,&x,&k,&u))return FALSE;
 const auto creation=(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime;
 if(creation!=p->creation)return FALSE;
 wchar_t ownPath[1024]{};DWORD length=GetModuleFileNameW(self,ownPath,1024);
 if(!length||length>=1024||_wcsicmp(ownPath,p->dllPath))return FALSE;
 HANDLE map=reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(p->mappingHandle));
 shared=static_cast<Shared*>(MapViewOfFile(map,FILE_MAP_ALL_ACCESS,0,0,mappingBytes));
 if(!shared){CloseHandle(map);return FALSE;}
 if(shared->magic!=magic||shared->version!=version||memcmp(shared->nonce,p->nonce,16)||strcmp(shared->buildId,M1_BUILD_ID)||strcmp(shared->profile,profileId)){CloseHandle(map);return FALSE;}
 const bool isRoot=(p->pid==shared->expectedPid&&creation==shared->creation);
 LONG procSlot=-1;
 if(isRoot){procSlot=0;}
 else{
  const LONG n=read32(&shared->processCount);
  const DWORD limit=n>0?(static_cast<DWORD>(n)<maxTrackedProcesses?static_cast<DWORD>(n):maxTrackedProcesses):0;
  for(DWORD i=1;i<limit;++i){
   if(shared->processes[i].pid==p->pid&&shared->processes[i].creation==creation){procSlot=static_cast<LONG>(i);break;}
  }
  if(procSlot<1){CloseHandle(map);return FALSE;}
 }
 selfPid=p->pid;selfCreation=creation;selfPayload=*p;
 if((p->flags&payloadFlagPropagateChildren)!=0){
  retainedMapHandle=map;
  for(DWORD i=0;i<length&&i+1<sizeof(selfDllPathAnsi);++i){
   if(ownPath[i]>127){selfDllPathAnsi[0]='\0';break;}
   selfDllPathAnsi[i]=static_cast<char>(ownPath[i]);
   selfDllPathAnsi[i+1]='\0';
  }
 }else{
  CloseHandle(map);
 }

 const HMODULE kernelbase=GetModuleHandleW(L"kernelbase.dll");
 const HMODULE kernel32=GetModuleHandleW(L"kernel32.dll");
 const HMODULE advapi32=GetModuleHandleW(L"advapi32.dll");
 struct HookEntry {const char* name;PVOID* target;PVOID detour;HMODULE primary;HMODULE fallback;bool optional;DWORD regBit;};
 HookEntry allEntries[20]={
  {"GetLocalTime",reinterpret_cast<PVOID*>(&originalGetLocalTime),reinterpret_cast<PVOID>(&observedGetLocalTime),kernelbase,kernel32,false,0},
  {"GetTimeZoneInformation",reinterpret_cast<PVOID*>(&originalGetTimeZoneInformation),reinterpret_cast<PVOID>(&observedGetTimeZoneInformation),kernelbase,kernel32,false,0},
  {"GetDynamicTimeZoneInformation",reinterpret_cast<PVOID*>(&originalGetDynamicTimeZoneInformation),reinterpret_cast<PVOID>(&observedGetDynamicTimeZoneInformation),kernelbase,kernel32,false,0},
  {"SystemTimeToTzSpecificLocalTime",reinterpret_cast<PVOID*>(&originalSystemTimeToTzSpecificLocalTime),reinterpret_cast<PVOID>(&observedSystemTimeToTzSpecificLocalTime),kernelbase,kernel32,false,0},
  {"GetTimeZoneInformationForYear",reinterpret_cast<PVOID*>(&originalGetTimeZoneInformationForYear),reinterpret_cast<PVOID>(&observedGetTimeZoneInformationForYear),kernelbase,kernel32,false,0},
  {"SystemTimeToTzSpecificLocalTimeEx",reinterpret_cast<PVOID*>(&originalSystemTimeToTzSpecificLocalTimeEx),reinterpret_cast<PVOID>(&observedSystemTimeToTzSpecificLocalTimeEx),kernelbase,kernel32,false,0},
  {"TzSpecificLocalTimeToSystemTime",reinterpret_cast<PVOID*>(&originalTzSpecificLocalTimeToSystemTime),reinterpret_cast<PVOID>(&observedTzSpecificLocalTimeToSystemTime),kernelbase,kernel32,false,0},
  {"TzSpecificLocalTimeToSystemTimeEx",reinterpret_cast<PVOID*>(&originalTzSpecificLocalTimeToSystemTimeEx),reinterpret_cast<PVOID>(&observedTzSpecificLocalTimeToSystemTimeEx),kernelbase,kernel32,false,0},
  {"FileTimeToLocalFileTime",reinterpret_cast<PVOID*>(&originalFileTimeToLocalFileTime),reinterpret_cast<PVOID>(&observedFileTimeToLocalFileTime),kernelbase,kernel32,false,0},
  {"LocalFileTimeToFileTime",reinterpret_cast<PVOID*>(&originalLocalFileTimeToFileTime),reinterpret_cast<PVOID>(&observedLocalFileTimeToFileTime),kernelbase,kernel32,false,0},
  // Registry hooks (indices 10..16, only attached when payloadFlagTraceRegistry is set)
  {"RegOpenKeyExW",reinterpret_cast<PVOID*>(&originalRegOpenKeyExW),reinterpret_cast<PVOID>(&observedRegOpenKeyExW),kernelbase,advapi32,false,1u<<0},
  {"RegOpenKeyExA",reinterpret_cast<PVOID*>(&originalRegOpenKeyExA),reinterpret_cast<PVOID>(&observedRegOpenKeyExA),kernelbase,advapi32,false,1u<<1},
  {"RegQueryValueExW",reinterpret_cast<PVOID*>(&originalRegQueryValueExW),reinterpret_cast<PVOID>(&observedRegQueryValueExW),kernelbase,advapi32,false,1u<<2},
  {"RegQueryValueExA",reinterpret_cast<PVOID*>(&originalRegQueryValueExA),reinterpret_cast<PVOID>(&observedRegQueryValueExA),kernelbase,advapi32,false,1u<<3},
  {"RegGetValueW",reinterpret_cast<PVOID*>(&originalRegGetValueW),reinterpret_cast<PVOID>(&observedRegGetValueW),kernelbase,advapi32,false,1u<<4},
  {"RegGetValueA",reinterpret_cast<PVOID*>(&originalRegGetValueA),reinterpret_cast<PVOID>(&observedRegGetValueA),kernelbase,advapi32,false,1u<<5},
  {"RegCloseKey",reinterpret_cast<PVOID*>(&originalRegCloseKey),reinterpret_cast<PVOID>(&observedRegCloseKey),kernelbase,advapi32,false,0},
  // Child propagation hooks (indices 17..18, only attached when payloadFlagPropagateChildren is set)
  {"CreateProcessW",reinterpret_cast<PVOID*>(&originalCreateProcessW),reinterpret_cast<PVOID>(&observedCreateProcessW),kernelbase,kernel32,false,0},
  {"CreateProcessA",reinterpret_cast<PVOID*>(&originalCreateProcessA),reinterpret_cast<PVOID>(&observedCreateProcessA),kernelbase,kernel32,false,0},
  {nullptr,nullptr,nullptr,nullptr,nullptr,true,0}
 };
 const bool wantReg=(p->flags&payloadFlagTraceRegistry)!=0;
 const bool wantChild=(p->flags&payloadFlagPropagateChildren)!=0;
 PVOID activeTargets[19]{};
 PVOID* activePtrs[19]{};
 PVOID activeDetours[19]{};
 DWORD activeCount=0,regMask=0;
 auto addHook=[&](const HookEntry& e)->bool{
  PVOID addr=resolveExport(e.primary,e.fallback,e.name);
  if(!addr)return false;
  for(DWORD j=0;j<activeCount;++j){
   if(activeTargets[j]==addr)return false;
  }
  *e.target=addr;
  activeTargets[activeCount]=addr;
  activePtrs[activeCount]=e.target;
  activeDetours[activeCount]=e.detour;
  ++activeCount;
  regMask|=e.regBit;
  return true;
 };
 for(DWORD i=0;i<apiCount;++i){
  if(!addHook(allEntries[i])){
   if(isRoot){shared->hookError=ERROR_PROC_NOT_FOUND;InterlockedExchange(&shared->ready,-1);}
   shared->processes[procSlot].hookError=ERROR_PROC_NOT_FOUND;InterlockedExchange(&shared->processes[procSlot].ready,-1);
   return FALSE;
  }
 }
 if(wantReg){
  for(DWORD i=10;i<=16;++i){
   if(!addHook(allEntries[i])){
    if(isRoot){shared->hookError=ERROR_PROC_NOT_FOUND;InterlockedExchange(&shared->ready,-1);}
    shared->processes[procSlot].hookError=ERROR_PROC_NOT_FOUND;InterlockedExchange(&shared->processes[procSlot].ready,-1);
    return FALSE;
   }
  }
 }
 if(wantChild){
  for(DWORD i=17;i<=18;++i){
   addHook(allEntries[i]); // Best-effort: if CreateProcessW/A unavailable or aliased, continue without crashing
  }
 }

 LONG error=DetourTransactionBegin();
 if(error==NO_ERROR){
  error=DetourUpdateThread(GetCurrentThread());
  for(DWORD i=0;i<activeCount&&error==NO_ERROR;++i)error=DetourAttach(activePtrs[i],activeDetours[i]);
  if(error==NO_ERROR)error=DetourTransactionCommit();else DetourTransactionAbort();
 }
 shared->processes[procSlot].hookError=static_cast<DWORD>(error);
 if(isRoot)shared->hookError=static_cast<DWORD>(error);
 if(error!=NO_ERROR){
  InterlockedExchange(&shared->processes[procSlot].ready,-1);
  if(isRoot)InterlockedExchange(&shared->ready,-1);
  return FALSE;
 }
 shared->processes[procSlot].hookedApiMask=allApisMask;
 shared->processes[procSlot].hookedRegMask=regMask;
 if(isRoot){
  shared->hookedApiMask=allApisMask;
  shared->hookedRegMask=regMask;
  shared->readyPid=p->pid;shared->readyCreation=creation;memcpy(shared->readyNonce,p->nonce,16);
  memcpy(shared->readyBuild,M1_BUILD_ID,sizeof(M1_BUILD_ID));memcpy(shared->readyProfile,profileId,sizeof(profileId));
  if((p->flags&payloadFlagOpenOnReady)!=0){
   LARGE_INTEGER q{};QueryPerformanceCounter(&q);
   atomicSet64(&shared->dllOpenedQpc,q.QuadPart);
   InterlockedExchange(&shared->startupOpened,1);
   InterlockedExchange(&shared->processes[0].startupOpened,1);
   InterlockedExchange(&shared->gate,1);
  }
  InterlockedExchange(&shared->processes[0].ready,1);
  InterlockedExchange(&shared->ready,1);
 }else{
  InterlockedExchange(&shared->processes[procSlot].startupOpened,1);
  InterlockedExchange(&shared->processes[procSlot].ready,1);
 }
 return TRUE;
}
