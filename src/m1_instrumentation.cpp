#include "m1_api_hooks.h"
#include "m1_build_identity.h"
#include <detours.h>
#include <intrin.h>
namespace {
analyzer::m1::Shared* shared=nullptr;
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

__declspec(noinline) void WINAPI observedGetLocalTime(LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 analyzer::m1::callGetLocalTime(shared,originalGetLocalTime,output,caller);
}
__declspec(noinline) DWORD WINAPI observedGetTimeZoneInformation(LPTIME_ZONE_INFORMATION output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callGetTimeZoneInformation(shared,originalGetTimeZoneInformation,output,caller);
}
__declspec(noinline) DWORD WINAPI observedGetDynamicTimeZoneInformation(PDYNAMIC_TIME_ZONE_INFORMATION output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callGetDynamicTimeZoneInformation(shared,originalGetDynamicTimeZoneInformation,output,caller);
}
__declspec(noinline) BOOL WINAPI observedSystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callSystemTimeToTzSpecificLocalTime(shared,originalSystemTimeToTzSpecificLocalTime,timezone,input,output,caller);
}
__declspec(noinline) BOOL WINAPI observedGetTimeZoneInformationForYear(USHORT year,PDYNAMIC_TIME_ZONE_INFORMATION dynamicTz,LPTIME_ZONE_INFORMATION output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callGetTimeZoneInformationForYear(shared,originalGetTimeZoneInformationForYear,year,dynamicTz,output,caller);
}
__declspec(noinline) BOOL WINAPI observedSystemTimeToTzSpecificLocalTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callSystemTimeToTzSpecificLocalTimeEx(shared,originalSystemTimeToTzSpecificLocalTimeEx,timezone,input,output,caller);
}
__declspec(noinline) BOOL WINAPI observedTzSpecificLocalTimeToSystemTime(const TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callTzSpecificLocalTimeToSystemTime(shared,originalTzSpecificLocalTimeToSystemTime,timezone,input,output,caller);
}
__declspec(noinline) BOOL WINAPI observedTzSpecificLocalTimeToSystemTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callTzSpecificLocalTimeToSystemTimeEx(shared,originalTzSpecificLocalTimeToSystemTimeEx,timezone,input,output,caller);
}
__declspec(noinline) BOOL WINAPI observedFileTimeToLocalFileTime(const FILETIME* input,LPFILETIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callFileTimeToLocalFileTime(shared,originalFileTimeToLocalFileTime,input,output,caller);
}
__declspec(noinline) BOOL WINAPI observedLocalFileTimeToFileTime(const FILETIME* input,LPFILETIME output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callLocalFileTimeToFileTime(shared,originalLocalFileTimeToFileTime,input,output,caller);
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

PVOID resolveExport(HMODULE kernelbase,HMODULE kernel32,const char* name){
 FARPROC p=kernelbase?GetProcAddress(kernelbase,name):nullptr;
 if(!p&&kernel32)p=GetProcAddress(kernel32,name);
 return reinterpret_cast<PVOID>(p);
}
}
BOOL WINAPI DllMain(HINSTANCE self,DWORD reason,LPVOID){
 using namespace analyzer::m1;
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
 shared=static_cast<Shared*>(MapViewOfFile(map,FILE_MAP_ALL_ACCESS,0,0,mappingBytes));CloseHandle(map);
 if(!shared)return FALSE;
 if(shared->magic!=magic||shared->version!=version||shared->expectedPid!=p->pid||shared->creation!=creation||memcmp(shared->nonce,p->nonce,16)||strcmp(shared->buildId,M1_BUILD_ID)||strcmp(shared->profile,profileId))return FALSE;

 const HMODULE kernelbase=GetModuleHandleW(L"kernelbase.dll");
 const HMODULE kernel32=GetModuleHandleW(L"kernel32.dll");
 struct HookEntry {const char* name;PVOID* target;PVOID detour;};
 HookEntry entries[apiCount]={
  {"GetLocalTime",reinterpret_cast<PVOID*>(&originalGetLocalTime),reinterpret_cast<PVOID>(&observedGetLocalTime)},
  {"GetTimeZoneInformation",reinterpret_cast<PVOID*>(&originalGetTimeZoneInformation),reinterpret_cast<PVOID>(&observedGetTimeZoneInformation)},
  {"GetDynamicTimeZoneInformation",reinterpret_cast<PVOID*>(&originalGetDynamicTimeZoneInformation),reinterpret_cast<PVOID>(&observedGetDynamicTimeZoneInformation)},
  {"SystemTimeToTzSpecificLocalTime",reinterpret_cast<PVOID*>(&originalSystemTimeToTzSpecificLocalTime),reinterpret_cast<PVOID>(&observedSystemTimeToTzSpecificLocalTime)},
  {"GetTimeZoneInformationForYear",reinterpret_cast<PVOID*>(&originalGetTimeZoneInformationForYear),reinterpret_cast<PVOID>(&observedGetTimeZoneInformationForYear)},
  {"SystemTimeToTzSpecificLocalTimeEx",reinterpret_cast<PVOID*>(&originalSystemTimeToTzSpecificLocalTimeEx),reinterpret_cast<PVOID>(&observedSystemTimeToTzSpecificLocalTimeEx)},
  {"TzSpecificLocalTimeToSystemTime",reinterpret_cast<PVOID*>(&originalTzSpecificLocalTimeToSystemTime),reinterpret_cast<PVOID>(&observedTzSpecificLocalTimeToSystemTime)},
  {"TzSpecificLocalTimeToSystemTimeEx",reinterpret_cast<PVOID*>(&originalTzSpecificLocalTimeToSystemTimeEx),reinterpret_cast<PVOID>(&observedTzSpecificLocalTimeToSystemTimeEx)},
  {"FileTimeToLocalFileTime",reinterpret_cast<PVOID*>(&originalFileTimeToLocalFileTime),reinterpret_cast<PVOID>(&observedFileTimeToLocalFileTime)},
  {"LocalFileTimeToFileTime",reinterpret_cast<PVOID*>(&originalLocalFileTimeToFileTime),reinterpret_cast<PVOID>(&observedLocalFileTimeToFileTime)}
 };
 PVOID resolved[apiCount]{};
 for(DWORD i=0;i<apiCount;++i){
  resolved[i]=resolveExport(kernelbase,kernel32,entries[i].name);
  if(!resolved[i]){shared->hookError=ERROR_PROC_NOT_FOUND;InterlockedExchange(&shared->ready,-1);return FALSE;}
  for(DWORD j=0;j<i;++j){
   if(resolved[j]==resolved[i]){shared->hookError=ERROR_ALREADY_EXISTS;InterlockedExchange(&shared->ready,-1);return FALSE;}
  }
  *entries[i].target=resolved[i];
 }

 LONG error=DetourTransactionBegin();
 if(error==NO_ERROR){
  error=DetourUpdateThread(GetCurrentThread());
  for(DWORD i=0;i<apiCount&&error==NO_ERROR;++i)error=DetourAttach(entries[i].target,entries[i].detour);
  if(error==NO_ERROR)error=DetourTransactionCommit();else DetourTransactionAbort();
 }
 shared->hookError=static_cast<DWORD>(error);
 if(error!=NO_ERROR){InterlockedExchange(&shared->ready,-1);return FALSE;}
 shared->hookedApiMask=allApisMask;
 shared->readyPid=p->pid;shared->readyCreation=creation;memcpy(shared->readyNonce,p->nonce,16);
 memcpy(shared->readyBuild,M1_BUILD_ID,sizeof(M1_BUILD_ID));memcpy(shared->readyProfile,profileId,sizeof(profileId));
 if((p->flags&payloadFlagOpenOnReady)!=0){
  LARGE_INTEGER q{};QueryPerformanceCounter(&q);
  InterlockedExchange64(&shared->dllOpenedQpc,q.QuadPart);
  InterlockedExchange(&shared->startupOpened,1);
  InterlockedExchange(&shared->gate,1);
 }
 InterlockedExchange(&shared->ready,1);
 return TRUE;
}
