#pragma once
#include "m1_wire.h"
namespace analyzer::m1 {
inline thread_local std::uint32_t g_hookDepth=0;
struct HookDepthGuard {
 bool top;
 HookDepthGuard() noexcept:top(g_hookDepth++==0){}
 ~HookDepthGuard() noexcept{--g_hookDepth;}
 HookDepthGuard(const HookDepthGuard&)=delete;
 HookDepthGuard& operator=(const HookDepthGuard&)=delete;
};

// Check presence of TZ environment variable without reading or storing its value.
inline void probeTzEnvPresence(Shared* s,LONG procSlot=-1) noexcept {
 if(!s)return;
 const DWORD saved=GetLastError();
 if(GetEnvironmentVariableW(L"TZ",nullptr,0)>0){
  InterlockedExchange(&s->tzEnvPresent,1);
  if(procSlot>=0&&static_cast<DWORD>(procSlot)<maxTrackedProcesses){
   InterlockedExchange(&s->processes[procSlot].tzEnvPresent,1);
  }
 }
 SetLastError(saved);
}

// Ten fixed core Win32 call paths (apiId 0..9): record outermost entry metadata only (saving LastError, zero dereference).
inline void callGetLocalTime(Shared* s,decltype(&GetLocalTime) original,LPSYSTEMTIME output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,0,0,caller);SetLastError(saved);}
 original(output);
}
inline DWORD callGetTimeZoneInformation(Shared* s,decltype(&GetTimeZoneInformation) original,LPTIME_ZONE_INFORMATION output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,1,0,caller);SetLastError(saved);}
 return original(output);
}
inline DWORD callGetDynamicTimeZoneInformation(Shared* s,decltype(&GetDynamicTimeZoneInformation) original,PDYNAMIC_TIME_ZONE_INFORMATION output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,2,0,caller);SetLastError(saved);}
 return original(output);
}
inline BOOL callSystemTimeToTzSpecificLocalTime(Shared* s,decltype(&SystemTimeToTzSpecificLocalTime) original,const TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,3,timezone==nullptr?1:2,caller);SetLastError(saved);}
 return original(timezone,input,output);
}
inline BOOL callGetTimeZoneInformationForYear(Shared* s,decltype(&GetTimeZoneInformationForYear) original,USHORT year,PDYNAMIC_TIME_ZONE_INFORMATION dynamicTz,LPTIME_ZONE_INFORMATION output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,4,dynamicTz==nullptr?1:2,caller);SetLastError(saved);}
 return original(year,dynamicTz,output);
}
inline BOOL callSystemTimeToTzSpecificLocalTimeEx(Shared* s,decltype(&SystemTimeToTzSpecificLocalTimeEx) original,const DYNAMIC_TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,5,timezone==nullptr?1:2,caller);SetLastError(saved);}
 return original(timezone,input,output);
}
inline BOOL callTzSpecificLocalTimeToSystemTime(Shared* s,decltype(&TzSpecificLocalTimeToSystemTime) original,const TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,6,timezone==nullptr?1:2,caller);SetLastError(saved);}
 return original(timezone,input,output);
}
inline BOOL callTzSpecificLocalTimeToSystemTimeEx(Shared* s,decltype(&TzSpecificLocalTimeToSystemTimeEx) original,const DYNAMIC_TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,7,timezone==nullptr?1:2,caller);SetLastError(saved);}
 return original(timezone,input,output);
}
inline BOOL callFileTimeToLocalFileTime(Shared* s,decltype(&FileTimeToLocalFileTime) original,const FILETIME* input,LPFILETIME output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,8,0,caller);SetLastError(saved);}
 return original(input,output);
}
inline BOOL callLocalFileTimeToFileTime(Shared* s,decltype(&LocalFileTimeToFileTime) original,const FILETIME* input,LPFILETIME output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,9,0,caller);SetLastError(saved);}
 return original(input,output);
}

// Optional Win8+ Win32 timezone APIs (apiId 10..11)
using FnEnumDynamicTimeZoneInformation=DWORD(WINAPI*)(DWORD,PDYNAMIC_TIME_ZONE_INFORMATION);
using FnGetDynamicTimeZoneInformationEffectiveYears=DWORD(WINAPI*)(const PDYNAMIC_TIME_ZONE_INFORMATION,LPDWORD,LPDWORD);
inline DWORD callEnumDynamicTimeZoneInformation(Shared* s,FnEnumDynamicTimeZoneInformation original,DWORD dwIndex,PDYNAMIC_TIME_ZONE_INFORMATION output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,10,0,caller);SetLastError(saved);}
 return original(dwIndex,output);
}
inline DWORD callGetDynamicTimeZoneInformationEffectiveYears(Shared* s,FnGetDynamicTimeZoneInformationEffectiveYears original,const PDYNAMIC_TIME_ZONE_INFORMATION tz,LPDWORD firstYear,LPDWORD lastYear,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,11,0,caller);SetLastError(saved);}
 return original(tz,firstYear,lastYear);
}

// Optional V1.1 extended runtime/CRT probes (apiId 12..20)
using FnRtlQueryTimeZoneInformation=LONG(WINAPI*)(PVOID);
using FnCrtTzset=void(__cdecl*)();
using FnCrtLocaltime64S=int(__cdecl*)(void*,const std::int64_t*);
using FnCrtLocaltime64=void*(__cdecl*)(const std::int64_t*);
using FnCrtLocaltime32S=int(__cdecl*)(void*,const std::int32_t*);
using FnCrtMktime64=std::int64_t(__cdecl*)(void*);
using FnCrtGetTimezone=int(__cdecl*)(long*);
using FnCrtGetDaylight=int(__cdecl*)(int*);
using FnCrtGetDstbias=int(__cdecl*)(long*);

inline LONG callRtlQueryTimeZoneInformation(Shared* s,FnRtlQueryTimeZoneInformation original,PVOID output,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,12,0,caller);SetLastError(saved);}
 return original(output);
}
inline void callCrtTzset(Shared* s,FnCrtTzset original,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0,LONG procSlot=-1){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();probeTzEnvPresence(s,procSlot);recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,13,0,caller);SetLastError(saved);}
 original();
}
inline int callCrtLocaltime64S(Shared* s,FnCrtLocaltime64S original,void* outTm,const std::int64_t* timer,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0,LONG procSlot=-1){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();probeTzEnvPresence(s,procSlot);recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,14,0,caller);SetLastError(saved);}
 return original(outTm,timer);
}
inline void* callCrtLocaltime64(Shared* s,FnCrtLocaltime64 original,const std::int64_t* timer,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0,LONG procSlot=-1){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();probeTzEnvPresence(s,procSlot);recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,15,0,caller);SetLastError(saved);}
 return original(timer);
}
inline int callCrtLocaltime32S(Shared* s,FnCrtLocaltime32S original,void* outTm,const std::int32_t* timer,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0,LONG procSlot=-1){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();probeTzEnvPresence(s,procSlot);recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,16,0,caller);SetLastError(saved);}
 return original(outTm,timer);
}
inline std::int64_t callCrtMktime64(Shared* s,FnCrtMktime64 original,void* tmPtr,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0,LONG procSlot=-1){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();probeTzEnvPresence(s,procSlot);recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,17,0,caller);SetLastError(saved);}
 return original(tmPtr);
}
inline int callCrtGetTimezone(Shared* s,FnCrtGetTimezone original,long* outSec,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0,LONG procSlot=-1){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();probeTzEnvPresence(s,procSlot);recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,18,0,caller);SetLastError(saved);}
 return original(outSec);
}
inline int callCrtGetDaylight(Shared* s,FnCrtGetDaylight original,int* outDaylight,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0,LONG procSlot=-1){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();probeTzEnvPresence(s,procSlot);recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,19,0,caller);SetLastError(saved);}
 return original(outDaylight);
}
inline int callCrtGetDstbias(Shared* s,FnCrtGetDstbias original,long* outBias,std::uint64_t caller=0,DWORD pid=0,std::uint64_t creation=0,LONG procSlot=-1){
 HookDepthGuard guard;
 if(guard.top&&s){const DWORD saved=GetLastError();probeTzEnvPresence(s,procSlot);recordEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,20,0,caller);SetLastError(saved);}
 return original(outBias);
}
}
