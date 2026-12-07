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
LONG selfProcSlot=-1;
DWORD selfArch=
#if defined(_M_AMD64)
 IMAGE_FILE_MACHINE_AMD64;
#elif defined(_M_IX86)
 IMAGE_FILE_MACHINE_I386;
#else
 0;
#endif

struct LdrDllLoadedNotificationData {
 ULONG Flags;
 const analyzer::m1::NtUnicodeString* FullDllName;
 const analyzer::m1::NtUnicodeString* BaseDllName;
 PVOID DllBase;
 ULONG SizeOfImage;
};
struct LdrDllUnloadedNotificationData {
 ULONG Flags;
 const analyzer::m1::NtUnicodeString* FullDllName;
 const analyzer::m1::NtUnicodeString* BaseDllName;
 PVOID DllBase;
 ULONG SizeOfImage;
};
union LdrDllNotificationData {
 LdrDllLoadedNotificationData Loaded;
 LdrDllUnloadedNotificationData Unloaded;
};
inline constexpr ULONG kLdrDllNotificationLoaded=1;
using FnLdrDllNotification=VOID(CALLBACK*)(ULONG Reason,const LdrDllNotificationData* Data,PVOID Context);
using FnLdrRegisterDllNotification=LONG(NTAPI*)(ULONG Flags,FnLdrDllNotification NotificationFunction,PVOID Context,PVOID* Cookie);
using FnLdrUnregisterDllNotification=LONG(NTAPI*)(PVOID Cookie);
using FnGetProcessMitigationPolicy=BOOL(WINAPI*)(HANDLE,PROCESS_MITIGATION_POLICY,PVOID,SIZE_T);

PVOID g_ldrCookie=nullptr;
FnLdrUnregisterDllNotification pLdrUnregisterDllNotification=nullptr;
FnGetProcessMitigationPolicy pGetProcessMitigationPolicy=nullptr;
analyzer::m1::FnNtQueryKey originalNtQueryKey=nullptr;
volatile LONG g_attachedWin8Mask=0;
volatile LONG g_attachedExtMask=0;
volatile LONG g_processDetaching=0;
volatile LONG g_lateHookLock=0;
thread_local bool g_inLdrCallback=false;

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
analyzer::m1::FnEnumDynamicTimeZoneInformation originalEnumDynamicTimeZoneInformation=nullptr;
analyzer::m1::FnGetDynamicTimeZoneInformationEffectiveYears originalGetDynamicTimeZoneInformationEffectiveYears=nullptr;

analyzer::m1::FnRtlQueryTimeZoneInformation originalRtlQueryTimeZoneInformation=nullptr;
analyzer::m1::FnCrtTzset originalCrtTzset=nullptr;
analyzer::m1::FnCrtLocaltime64S originalCrtLocaltime64S=nullptr;
analyzer::m1::FnCrtLocaltime64 originalCrtLocaltime64=nullptr;
analyzer::m1::FnCrtLocaltime32S originalCrtLocaltime32S=nullptr;
analyzer::m1::FnCrtMktime64 originalCrtMktime64=nullptr;
analyzer::m1::FnCrtGetTimezone originalCrtGetTimezone=nullptr;
analyzer::m1::FnCrtGetDaylight originalCrtGetDaylight=nullptr;
analyzer::m1::FnCrtGetDstbias originalCrtGetDstbias=nullptr;

decltype(&RegOpenKeyExW) originalRegOpenKeyExW=nullptr;
decltype(&RegOpenKeyExA) originalRegOpenKeyExA=nullptr;
decltype(&RegQueryValueExW) originalRegQueryValueExW=nullptr;
decltype(&RegQueryValueExA) originalRegQueryValueExA=nullptr;
decltype(&RegGetValueW) originalRegGetValueW=nullptr;
decltype(&RegGetValueA) originalRegGetValueA=nullptr;
decltype(&RegCloseKey) originalRegCloseKey=nullptr;
analyzer::m1::FnNtOpenKey originalNtOpenKey=nullptr;
analyzer::m1::FnNtOpenKeyEx originalNtOpenKeyEx=nullptr;
analyzer::m1::FnNtQueryValueKey originalNtQueryValueKey=nullptr;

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
__declspec(noinline) DWORD WINAPI observedEnumDynamicTimeZoneInformation(DWORD dwIndex,PDYNAMIC_TIME_ZONE_INFORMATION output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callEnumDynamicTimeZoneInformation(shared,originalEnumDynamicTimeZoneInformation,dwIndex,output,caller,selfPid,selfCreation);
}
__declspec(noinline) DWORD WINAPI observedGetDynamicTimeZoneInformationEffectiveYears(const PDYNAMIC_TIME_ZONE_INFORMATION tz,LPDWORD firstYear,LPDWORD lastYear){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callGetDynamicTimeZoneInformationEffectiveYears(shared,originalGetDynamicTimeZoneInformationEffectiveYears,tz,firstYear,lastYear,caller,selfPid,selfCreation);
}

__declspec(noinline) LONG WINAPI observedRtlQueryTimeZoneInformation(PVOID output){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRtlQueryTimeZoneInformation(shared,originalRtlQueryTimeZoneInformation,output,caller,selfPid,selfCreation);
}
__declspec(noinline) void __cdecl observedCrtTzset(){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 analyzer::m1::callCrtTzset(shared,originalCrtTzset,caller,selfPid,selfCreation,selfProcSlot);
}
__declspec(noinline) int __cdecl observedCrtLocaltime64S(void* outTm,const std::int64_t* timer){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callCrtLocaltime64S(shared,originalCrtLocaltime64S,outTm,timer,caller,selfPid,selfCreation,selfProcSlot);
}
__declspec(noinline) void* __cdecl observedCrtLocaltime64(const std::int64_t* timer){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callCrtLocaltime64(shared,originalCrtLocaltime64,timer,caller,selfPid,selfCreation,selfProcSlot);
}
__declspec(noinline) int __cdecl observedCrtLocaltime32S(void* outTm,const std::int32_t* timer){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callCrtLocaltime32S(shared,originalCrtLocaltime32S,outTm,timer,caller,selfPid,selfCreation,selfProcSlot);
}
__declspec(noinline) std::int64_t __cdecl observedCrtMktime64(void* tmPtr){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callCrtMktime64(shared,originalCrtMktime64,tmPtr,caller,selfPid,selfCreation,selfProcSlot);
}
__declspec(noinline) int __cdecl observedCrtGetTimezone(long* outSec){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callCrtGetTimezone(shared,originalCrtGetTimezone,outSec,caller,selfPid,selfCreation,selfProcSlot);
}
__declspec(noinline) int __cdecl observedCrtGetDaylight(int* outDaylight){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callCrtGetDaylight(shared,originalCrtGetDaylight,outDaylight,caller,selfPid,selfCreation,selfProcSlot);
}
__declspec(noinline) int __cdecl observedCrtGetDstbias(long* outBias){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callCrtGetDstbias(shared,originalCrtGetDstbias,outBias,caller,selfPid,selfCreation,selfProcSlot);
}

__declspec(noinline) LSTATUS APIENTRY observedRegOpenKeyExW(HKEY hKey,LPCWSTR lpSubKey,DWORD ulOptions,REGSAM samDesired,PHKEY phkResult){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRegOpenKeyExW(shared,regTable,originalRegOpenKeyExW,hKey,lpSubKey,ulOptions,samDesired,phkResult,caller,selfPid,selfCreation,originalNtQueryKey);
}
__declspec(noinline) LSTATUS APIENTRY observedRegOpenKeyExA(HKEY hKey,LPCSTR lpSubKey,DWORD ulOptions,REGSAM samDesired,PHKEY phkResult){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRegOpenKeyExA(shared,regTable,originalRegOpenKeyExA,hKey,lpSubKey,ulOptions,samDesired,phkResult,caller,selfPid,selfCreation,originalNtQueryKey);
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
 return analyzer::m1::callRegGetValueW(shared,regTable,originalRegGetValueW,hKey,lpSubKey,lpValue,dwFlags,pdwType,pvData,pcbData,caller,selfPid,selfCreation,originalNtQueryKey);
}
__declspec(noinline) LSTATUS APIENTRY observedRegGetValueA(HKEY hKey,LPCSTR lpSubKey,LPCSTR lpValue,DWORD dwFlags,LPDWORD pdwType,PVOID pvData,LPDWORD pcbData){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callRegGetValueA(shared,regTable,originalRegGetValueA,hKey,lpSubKey,lpValue,dwFlags,pdwType,pvData,pcbData,caller,selfPid,selfCreation,originalNtQueryKey);
}
__declspec(noinline) LSTATUS APIENTRY observedRegCloseKey(HKEY hKey){
 return analyzer::m1::callRegCloseKey(regTable,originalRegCloseKey,hKey);
}
__declspec(noinline) LONG NTAPI observedNtOpenKey(PHANDLE keyHandle,ACCESS_MASK desiredAccess,analyzer::m1::NtObjectAttributes* oa){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callNtOpenKey(shared,regTable,originalNtOpenKey,keyHandle,desiredAccess,oa,caller,selfPid,selfCreation,originalNtQueryKey);
}
__declspec(noinline) LONG NTAPI observedNtOpenKeyEx(PHANDLE keyHandle,ACCESS_MASK desiredAccess,analyzer::m1::NtObjectAttributes* oa,ULONG openOptions){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callNtOpenKeyEx(shared,regTable,originalNtOpenKeyEx,keyHandle,desiredAccess,oa,openOptions,caller,selfPid,selfCreation,originalNtQueryKey);
}
__declspec(noinline) LONG NTAPI observedNtQueryValueKey(HANDLE keyHandle,analyzer::m1::NtUnicodeString* valueName,ULONG infoClass,PVOID keyValueInfo,ULONG length,PULONG resultLength){
 const auto caller=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(_ReturnAddress()));
 return analyzer::m1::callNtQueryValueKey(shared,regTable,originalNtQueryValueKey,keyHandle,valueName,infoClass,keyValueInfo,length,resultLength,caller,selfPid,selfCreation);
}

bool wideEqAsciiI(const wchar_t* w,std::size_t wChars,const char* ascii) noexcept {
 if(!w||!ascii)return false;
 std::size_t i=0;
 for(;ascii[i];++i){
  if(i>=wChars)return false;
  wchar_t c=w[i];
  if(c>=L'A'&&c<=L'Z')c=static_cast<wchar_t>(c+(L'a'-L'A'));
  char a=ascii[i];
  if(a>='A'&&a<='Z')a=static_cast<char>(a+('a'-'A'));
  if(c!=static_cast<wchar_t>(static_cast<unsigned char>(a)))return false;
 }
 return i==wChars||(w[i]==L'\0');
}

void wideNtToUtf8(const analyzer::m1::NtUnicodeString* us,char* dst,std::size_t cap) noexcept {
 if(!cap)return;
 dst[0]='\0';
 if(!us||!us->Buffer||us->Length==0)return;
 const int chars=static_cast<int>(us->Length/sizeof(wchar_t));
 if(chars<=0)return;
 int written=WideCharToMultiByte(CP_UTF8,0,us->Buffer,chars,dst,static_cast<int>(cap-1),nullptr,nullptr);
 if(written<0)written=0;
 if(static_cast<std::size_t>(written)>=cap)written=static_cast<int>(cap-1);
 dst[written]='\0';
}

struct LateHookSpec {const char* name;PVOID* target;PVOID detour;DWORD bit;};

// Pure in-memory PE export scan (zero loader-lock re-entry; skips forwarded exports).
PVOID findDirectExportNoLock(HMODULE mod,const char* funcName) noexcept {
 if(!mod||!funcName)return nullptr;
 const auto* base=reinterpret_cast<const unsigned char*>(mod);
 const auto* dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
 if(dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<=0)return nullptr;
 const auto* nt=reinterpret_cast<const IMAGE_NT_HEADERS*>(base+dos->e_lfanew);
 if(nt->Signature!=IMAGE_NT_SIGNATURE)return nullptr;
 const auto& dir=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
 if(!dir.VirtualAddress||!dir.Size)return nullptr;
 const auto* exp=reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base+dir.VirtualAddress);
 const auto* names=reinterpret_cast<const DWORD*>(base+exp->AddressOfNames);
 const auto* ords=reinterpret_cast<const WORD*>(base+exp->AddressOfNameOrdinals);
 const auto* funcs=reinterpret_cast<const DWORD*>(base+exp->AddressOfFunctions);
 for(DWORD i=0;i<exp->NumberOfNames;++i){
  const char* name=reinterpret_cast<const char*>(base+names[i]);
  if(strcmp(name,funcName)==0){
   const DWORD rva=funcs[ords[i]];
   if(rva>=dir.VirtualAddress&&rva<dir.VirtualAddress+dir.Size)return nullptr; // Forwarded
   return const_cast<unsigned char*>(base+rva);
  }
 }
 return nullptr;
}

void recordMainImageSpan() noexcept {
 using namespace analyzer::m1;
 if(!shared)return;
 HMODULE mainMod=GetModuleHandleW(nullptr);
 if(!mainMod)return;
 const auto* base=reinterpret_cast<const unsigned char*>(mainMod);
 const auto* dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
 if(dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<=0)return;
 const auto* nt=reinterpret_cast<const IMAGE_NT_HEADERS*>(base+dos->e_lfanew);
 if(nt->Signature!=IMAGE_NT_SIGNATURE||nt->OptionalHeader.SizeOfImage==0)return;
 wchar_t exePathW[1024]{};
 const DWORD exeLen=GetModuleFileNameW(mainMod,exePathW,1024);
 if(!exeLen||exeLen>=1024)return;
 const wchar_t* baseW=exePathW;
 for(DWORD i=0;i<exeLen;++i)if(exePathW[i]==L'\\'||exePathW[i]==L'/')baseW=exePathW+i+1;
 char nameBuf[64]{};
 char pathBuf[256]{};
 int nWritten=WideCharToMultiByte(CP_UTF8,0,baseW,-1,nameBuf,static_cast<int>(sizeof(nameBuf)-1),nullptr,nullptr);
 if(nWritten<=0)return;
 nameBuf[sizeof(nameBuf)-1]='\0';
 int pWritten=WideCharToMultiByte(CP_UTF8,0,exePathW,static_cast<int>(exeLen),pathBuf,static_cast<int>(sizeof(pathBuf)-1),nullptr,nullptr);
 if(pWritten<0)pWritten=0;
 pathBuf[pWritten]='\0';
 recordModuleSpan(shared,selfPid,selfCreation,static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(mainMod)),nt->OptionalHeader.SizeOfImage,nameBuf,pathBuf);
}

void attachLateCrtHooks(HMODULE mod) noexcept {
 using namespace analyzer::m1;
 if(!mod||!shared||selfProcSlot<0||read32(&g_processDetaching)!=0)return;
 constexpr DWORD kAllCrtMask=0x1FEu;
 if((static_cast<DWORD>(read32(&g_attachedExtMask))&kAllCrtMask)==kAllCrtMask)return;
 if(!tryLock(&g_lateHookLock))return; // Non-blocking under Loader Lock (fail-open)
 if(read32(&g_processDetaching)!=0){unlock(&g_lateHookLock);return;}
 static const LateHookSpec kCrtHooks[]={
  {"_tzset",reinterpret_cast<PVOID*>(&originalCrtTzset),reinterpret_cast<PVOID>(&observedCrtTzset),1u<<1},
  {"_localtime64_s",reinterpret_cast<PVOID*>(&originalCrtLocaltime64S),reinterpret_cast<PVOID>(&observedCrtLocaltime64S),1u<<2},
  {"_localtime64",reinterpret_cast<PVOID*>(&originalCrtLocaltime64),reinterpret_cast<PVOID>(&observedCrtLocaltime64),1u<<3},
  {"_localtime32_s",reinterpret_cast<PVOID*>(&originalCrtLocaltime32S),reinterpret_cast<PVOID>(&observedCrtLocaltime32S),1u<<4},
  {"_mktime64",reinterpret_cast<PVOID*>(&originalCrtMktime64),reinterpret_cast<PVOID>(&observedCrtMktime64),1u<<5},
  {"_get_timezone",reinterpret_cast<PVOID*>(&originalCrtGetTimezone),reinterpret_cast<PVOID>(&observedCrtGetTimezone),1u<<6},
  {"_get_daylight",reinterpret_cast<PVOID*>(&originalCrtGetDaylight),reinterpret_cast<PVOID>(&observedCrtGetDaylight),1u<<7},
  {"_get_dstbias",reinterpret_cast<PVOID*>(&originalCrtGetDstbias),reinterpret_cast<PVOID>(&observedCrtGetDstbias),1u<<8},
 };
 const DWORD curMask=static_cast<DWORD>(read32(&g_attachedExtMask));
 PVOID* ptrs[8]{};
 PVOID detours[8]{};
 DWORD count=0,addMask=0;
 for(const auto& spec:kCrtHooks){
  if((curMask&spec.bit)!=0)continue;
  PVOID fn=findDirectExportNoLock(mod,spec.name);
  if(!fn)fn=reinterpret_cast<PVOID>(GetProcAddress(mod,spec.name));
  if(!fn)continue;
  *spec.target=fn;
  ptrs[count]=spec.target;
  detours[count]=spec.detour;
  ++count;
  addMask|=spec.bit;
 }
 if(count){
  LONG err=DetourTransactionBegin();
  if(err==NO_ERROR){
   err=DetourUpdateThread(GetCurrentThread());
   for(DWORD i=0;i<count&&err==NO_ERROR;++i)err=DetourAttach(ptrs[i],detours[i]);
   if(err==NO_ERROR)err=DetourTransactionCommit();else DetourTransactionAbort();
  }
  if(err==NO_ERROR){
   InterlockedOr(&g_attachedExtMask,static_cast<LONG>(addMask));
   InterlockedOr(reinterpret_cast<volatile LONG*>(&shared->processes[selfProcSlot].hookedExtApiMask),static_cast<LONG>(addMask));
   InterlockedOr(reinterpret_cast<volatile LONG*>(&shared->hookedExtApiMask),static_cast<LONG>(addMask));
  }
 }
 unlock(&g_lateHookLock);
}

void attachLateWin8Hooks(HMODULE mod) noexcept {
 using namespace analyzer::m1;
 if(!mod||!shared||selfProcSlot<0||read32(&g_processDetaching)!=0)return;
 constexpr DWORD kAllWin8Mask=(1u<<10)|(1u<<11);
 if((static_cast<DWORD>(read32(&g_attachedWin8Mask))&kAllWin8Mask)==kAllWin8Mask)return;
 if(!tryLock(&g_lateHookLock))return; // Non-blocking under Loader Lock (fail-open)
 if(read32(&g_processDetaching)!=0){unlock(&g_lateHookLock);return;}
 static const LateHookSpec kWin8Hooks[]={
  {"EnumDynamicTimeZoneInformation",reinterpret_cast<PVOID*>(&originalEnumDynamicTimeZoneInformation),reinterpret_cast<PVOID>(&observedEnumDynamicTimeZoneInformation),1u<<10},
  {"GetDynamicTimeZoneInformationEffectiveYears",reinterpret_cast<PVOID*>(&originalGetDynamicTimeZoneInformationEffectiveYears),reinterpret_cast<PVOID>(&observedGetDynamicTimeZoneInformationEffectiveYears),1u<<11},
 };
 const HMODULE kb=GetModuleHandleW(L"kernelbase.dll");
 const DWORD curMask=static_cast<DWORD>(read32(&g_attachedWin8Mask));
 PVOID* ptrs[2]{};
 PVOID detours[2]{};
 DWORD count=0,addMask=0;
 for(const auto& spec:kWin8Hooks){
  if((curMask&spec.bit)!=0)continue;
  PVOID fn=kb?findDirectExportNoLock(kb,spec.name):nullptr;
  if(!fn)fn=findDirectExportNoLock(mod,spec.name);
  if(!fn)fn=reinterpret_cast<PVOID>(GetProcAddress(mod,spec.name));
  if(!fn)continue;
  *spec.target=fn;
  ptrs[count]=spec.target;
  detours[count]=spec.detour;
  ++count;
  addMask|=spec.bit;
 }
 if(count){
  LONG err=DetourTransactionBegin();
  if(err==NO_ERROR){
   err=DetourUpdateThread(GetCurrentThread());
   for(DWORD i=0;i<count&&err==NO_ERROR;++i)err=DetourAttach(ptrs[i],detours[i]);
   if(err==NO_ERROR)err=DetourTransactionCommit();else DetourTransactionAbort();
  }
  if(err==NO_ERROR){
   InterlockedOr(&g_attachedWin8Mask,static_cast<LONG>(addMask));
   InterlockedOr(reinterpret_cast<volatile LONG*>(&shared->processes[selfProcSlot].hookedApiMask),static_cast<LONG>(addMask));
   InterlockedOr(reinterpret_cast<volatile LONG*>(&shared->hookedApiMask),static_cast<LONG>(addMask));
  }
 }
 unlock(&g_lateHookLock);
}

VOID CALLBACK onLdrDllNotification(ULONG reason,const LdrDllNotificationData* data,PVOID){
 using namespace analyzer::m1;
 if(read32(&g_processDetaching)!=0||g_inLdrCallback)return;
 if(reason!=kLdrDllNotificationLoaded||!data||!data->Loaded.DllBase||!shared)return;
 struct LdrCbGuard {
  LdrCbGuard() noexcept {g_inLdrCallback=true;}
  ~LdrCbGuard() noexcept {g_inLdrCallback=false;}
 } ldrGuard;
 const DWORD saved=GetLastError();
 char nameBuf[64]{};
 char pathBuf[256]{};
 wideNtToUtf8(data->Loaded.BaseDllName,nameBuf,sizeof(nameBuf));
 wideNtToUtf8(data->Loaded.FullDllName,pathBuf,sizeof(pathBuf));
 if(nameBuf[0]){
  recordModuleSpan(shared,selfPid,selfCreation,static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(data->Loaded.DllBase)),data->Loaded.SizeOfImage,nameBuf,pathBuf);
 }
 if(data->Loaded.BaseDllName&&data->Loaded.BaseDllName->Buffer&&data->Loaded.BaseDllName->Length>0){
  const auto* bw=data->Loaded.BaseDllName->Buffer;
  const std::size_t bc=data->Loaded.BaseDllName->Length/sizeof(wchar_t);
  if((selfPayload.flags&payloadFlagExtendedRuntime)!=0&&(wideEqAsciiI(bw,bc,"ucrtbase.dll")||wideEqAsciiI(bw,bc,"msvcrt.dll"))){
   attachLateCrtHooks(static_cast<HMODULE>(data->Loaded.DllBase));
  }else if(wideEqAsciiI(bw,bc,"advapi32.dll")){
   attachLateWin8Hooks(static_cast<HMODULE>(data->Loaded.DllBase));
  }
 }
 SetLastError(saved);
}

bool propagateToChild(HANDLE hProcess,DWORD childPid) noexcept {
 using namespace analyzer::m1;
 if(!shared||!retainedMapHandle||!selfDllPathAnsi[0])return false;
 if(read32(&shared->gate)!=1)return false;
 atomicInc64(&shared->childAttempted);

 // WP1 (N06): Safe CIG / Code Integrity Guard detection — fail-open without tampering with mitigation policy.
 if(pGetProcessMitigationPolicy){
  PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY sigPolicy{};
  if(pGetProcessMitigationPolicy(hProcess,ProcessSignaturePolicy,&sigPolicy,sizeof(sigPolicy))&&
     (sigPolicy.MicrosoftSignedOnly||sigPolicy.StoreSignedOnly)){
   atomicInc64(&shared->childSkipped);
   atomicInc64(&shared->childSkippedByCig);
   return false;
  }
 }

 // Check architecture before attempting in-process DetourUpdateProcessWithDll.
 USHORT procMachine=0,nativeMachine=0;
 DWORD childArch=selfArch;
 if(IsWow64Process2(hProcess,&procMachine,&nativeMachine)){
  childArch=procMachine==IMAGE_FILE_MACHINE_UNKNOWN?nativeMachine:procMachine;
 }
 if(childArch!=selfArch){
  // Optional WP4 cross-arch relay (x64 parent -> WoW64 x86 child) when explicitly requested.
  if(selfArch==IMAGE_FILE_MACHINE_AMD64&&childArch==IMAGE_FILE_MACHINE_I386&&
     (selfPayload.flags&payloadFlagPropagateCrossArch)!=0){
   FILETIME c{},x{},k{},u{};
   if(GetProcessTimes(hProcess,&c,&x,&k,&u)){
    const auto childCreation=(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime;
    const auto lockStart=GetTickCount64();
    bool locked=false;
    while(GetTickCount64()-lockStart<500){
     if(tryLock(&shared->crossArchLock)){locked=true;break;}
     Sleep(1);
    }
    if(locked){
     shared->crossArchReq.childPid=childPid;
     shared->crossArchReq.parentPid=selfPid;
     shared->crossArchReq.childArch=childArch;
     shared->crossArchReq.childCreation=childCreation;
     InterlockedExchange(&shared->crossArchReq.state,1);
     const auto waitStart=GetTickCount64();
     LONG st=1;
     while(GetTickCount64()-waitStart<2000){
      st=read32(&shared->crossArchReq.state);
      if(st==2||st==3)break;
      Sleep(1);
     }
     InterlockedExchange(&shared->crossArchReq.state,0);
     unlock(&shared->crossArchLock);
     if(st==2){
      atomicInc64(&shared->childSucceeded);
      return true;
     }
    }
   }
  }
  atomicInc64(&shared->childSkipped);
  atomicInc64(&shared->childSkippedByCrossArch);
  return false;
 }

 FILETIME c{},x{},k{},u{};
 if(!GetProcessTimes(hProcess,&c,&x,&k,&u)){
  atomicInc64(&shared->childSkipped);
  atomicInc64(&shared->childSkippedByOther);
  return false;
 }
 const auto childCreation=(std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime;
 const LONG idx=InterlockedIncrement(&shared->processCount)-1;
 if(idx<1||static_cast<DWORD>(idx)>=maxTrackedProcesses){
  atomicInc64(&shared->childSkipped);
  atomicInc64(&shared->childSkippedByTableFull);
  return false;
 }
 LPCSTR dll=selfDllPathAnsi;
 if(!DetourUpdateProcessWithDll(hProcess,&dll,1)){
  atomicInc64(&shared->childSkipped);
  atomicInc64(&shared->childSkippedByOther);
  return false;
 }
 HANDLE childMap=nullptr;
 if(!DuplicateHandle(GetCurrentProcess(),retainedMapHandle,hProcess,&childMap,0,FALSE,DUPLICATE_SAME_ACCESS)){
  atomicInc64(&shared->childSkipped);
  atomicInc64(&shared->childSkippedByOther);
  return false;
 }
 Payload cp=selfPayload;
 cp.pid=childPid;
 cp.creation=childCreation;
 cp.mappingHandle=static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(childMap));
 cp.flags|=payloadFlagOpenOnReady;
 auto& rec=shared->processes[idx];
 rec.pid=childPid;rec.parentPid=selfPid;rec.creation=childCreation;rec.arch=selfArch;
 rec.hookError=0;rec.hookedApiMask=0;rec.hookedRegMask=0;rec.hookedExtApiMask=0;rec.startupOpened=0;
 InterlockedExchange(&rec.exited,0);
 InterlockedExchange(&rec.tzEnvPresent,0);
 InterlockedExchange(&rec.ready,0);
 if(!DetourCopyPayloadToProcess(hProcess,payloadGuid,&cp,sizeof(cp))){
  rec.pid=0;rec.creation=0;
  atomicInc64(&shared->childSkipped);
  atomicInc64(&shared->childSkippedByOther);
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
  InterlockedExchange(&g_processDetaching,1);
  if(g_ldrCookie&&pLdrUnregisterDllNotification){
   pLdrUnregisterDllNotification(g_ldrCookie);
   g_ldrCookie=nullptr;
  }
  if(shared&&selfProcSlot>=0&&static_cast<DWORD>(selfProcSlot)<maxTrackedProcesses){
   probeTzEnvPresence(shared,selfProcSlot);
   InterlockedExchange(&shared->processes[selfProcSlot].exited,1);
  }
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
 selfPid=p->pid;selfCreation=creation;selfPayload=*p;selfProcSlot=procSlot;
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
 const HMODULE ntdll=GetModuleHandleW(L"ntdll.dll");
 const HMODULE ucrtbase=GetModuleHandleW(L"ucrtbase.dll");
 const HMODULE msvcrt=GetModuleHandleW(L"msvcrt.dll");

 if(kernel32){
  pGetProcessMitigationPolicy=reinterpret_cast<FnGetProcessMitigationPolicy>(GetProcAddress(kernel32,"GetProcessMitigationPolicy"));
 }
 if(ntdll){
  originalNtQueryKey=reinterpret_cast<FnNtQueryKey>(GetProcAddress(ntdll,"NtQueryKey"));
  pLdrUnregisterDllNotification=reinterpret_cast<FnLdrUnregisterDllNotification>(GetProcAddress(ntdll,"LdrUnregisterDllNotification"));
 }
 probeTzEnvPresence(shared,procSlot);

 struct HookEntry {const char* name;PVOID* target;PVOID detour;HMODULE primary;HMODULE fallback;bool optional;DWORD coreBit;DWORD regBit;DWORD extBit;};
 HookEntry allEntries[34]={
  // Mandatory core Win32 APIs (indices 0..9)
  {"GetLocalTime",reinterpret_cast<PVOID*>(&originalGetLocalTime),reinterpret_cast<PVOID>(&observedGetLocalTime),kernelbase,kernel32,false,1u<<0,0,0},
  {"GetTimeZoneInformation",reinterpret_cast<PVOID*>(&originalGetTimeZoneInformation),reinterpret_cast<PVOID>(&observedGetTimeZoneInformation),kernelbase,kernel32,false,1u<<1,0,0},
  {"GetDynamicTimeZoneInformation",reinterpret_cast<PVOID*>(&originalGetDynamicTimeZoneInformation),reinterpret_cast<PVOID>(&observedGetDynamicTimeZoneInformation),kernelbase,kernel32,false,1u<<2,0,0},
  {"SystemTimeToTzSpecificLocalTime",reinterpret_cast<PVOID*>(&originalSystemTimeToTzSpecificLocalTime),reinterpret_cast<PVOID>(&observedSystemTimeToTzSpecificLocalTime),kernelbase,kernel32,false,1u<<3,0,0},
  {"GetTimeZoneInformationForYear",reinterpret_cast<PVOID*>(&originalGetTimeZoneInformationForYear),reinterpret_cast<PVOID>(&observedGetTimeZoneInformationForYear),kernelbase,kernel32,false,1u<<4,0,0},
  {"SystemTimeToTzSpecificLocalTimeEx",reinterpret_cast<PVOID*>(&originalSystemTimeToTzSpecificLocalTimeEx),reinterpret_cast<PVOID>(&observedSystemTimeToTzSpecificLocalTimeEx),kernelbase,kernel32,false,1u<<5,0,0},
  {"TzSpecificLocalTimeToSystemTime",reinterpret_cast<PVOID*>(&originalTzSpecificLocalTimeToSystemTime),reinterpret_cast<PVOID>(&observedTzSpecificLocalTimeToSystemTime),kernelbase,kernel32,false,1u<<6,0,0},
  {"TzSpecificLocalTimeToSystemTimeEx",reinterpret_cast<PVOID*>(&originalTzSpecificLocalTimeToSystemTimeEx),reinterpret_cast<PVOID>(&observedTzSpecificLocalTimeToSystemTimeEx),kernelbase,kernel32,false,1u<<7,0,0},
  {"FileTimeToLocalFileTime",reinterpret_cast<PVOID*>(&originalFileTimeToLocalFileTime),reinterpret_cast<PVOID>(&observedFileTimeToLocalFileTime),kernelbase,kernel32,false,1u<<8,0,0},
  {"LocalFileTimeToFileTime",reinterpret_cast<PVOID*>(&originalLocalFileTimeToFileTime),reinterpret_cast<PVOID>(&observedLocalFileTimeToFileTime),kernelbase,kernel32,false,1u<<9,0,0},
  // Optional Win8+ Win32 APIs (indices 10..11)
  {"EnumDynamicTimeZoneInformation",reinterpret_cast<PVOID*>(&originalEnumDynamicTimeZoneInformation),reinterpret_cast<PVOID>(&observedEnumDynamicTimeZoneInformation),kernelbase,advapi32,true,1u<<10,0,0},
  {"GetDynamicTimeZoneInformationEffectiveYears",reinterpret_cast<PVOID*>(&originalGetDynamicTimeZoneInformationEffectiveYears),reinterpret_cast<PVOID>(&observedGetDynamicTimeZoneInformationEffectiveYears),kernelbase,advapi32,true,1u<<11,0,0},
  // Registry hooks (indices 12..21, attached when payloadFlagTraceRegistry is set)
  {"RegOpenKeyExW",reinterpret_cast<PVOID*>(&originalRegOpenKeyExW),reinterpret_cast<PVOID>(&observedRegOpenKeyExW),kernelbase,advapi32,false,0,1u<<0,0},
  {"RegOpenKeyExA",reinterpret_cast<PVOID*>(&originalRegOpenKeyExA),reinterpret_cast<PVOID>(&observedRegOpenKeyExA),kernelbase,advapi32,false,0,1u<<1,0},
  {"RegQueryValueExW",reinterpret_cast<PVOID*>(&originalRegQueryValueExW),reinterpret_cast<PVOID>(&observedRegQueryValueExW),kernelbase,advapi32,false,0,1u<<2,0},
  {"RegQueryValueExA",reinterpret_cast<PVOID*>(&originalRegQueryValueExA),reinterpret_cast<PVOID>(&observedRegQueryValueExA),kernelbase,advapi32,false,0,1u<<3,0},
  {"RegGetValueW",reinterpret_cast<PVOID*>(&originalRegGetValueW),reinterpret_cast<PVOID>(&observedRegGetValueW),kernelbase,advapi32,false,0,1u<<4,0},
  {"RegGetValueA",reinterpret_cast<PVOID*>(&originalRegGetValueA),reinterpret_cast<PVOID>(&observedRegGetValueA),kernelbase,advapi32,false,0,1u<<5,0},
  {"RegCloseKey",reinterpret_cast<PVOID*>(&originalRegCloseKey),reinterpret_cast<PVOID>(&observedRegCloseKey),kernelbase,advapi32,false,0,0,0},
  {"NtOpenKey",reinterpret_cast<PVOID*>(&originalNtOpenKey),reinterpret_cast<PVOID>(&observedNtOpenKey),ntdll,nullptr,false,0,1u<<6,0},
  {"NtOpenKeyEx",reinterpret_cast<PVOID*>(&originalNtOpenKeyEx),reinterpret_cast<PVOID>(&observedNtOpenKeyEx),ntdll,nullptr,false,0,1u<<7,0},
  {"NtQueryValueKey",reinterpret_cast<PVOID*>(&originalNtQueryValueKey),reinterpret_cast<PVOID>(&observedNtQueryValueKey),ntdll,nullptr,false,0,1u<<8,0},
  // Child propagation hooks (indices 22..23, attached when payloadFlagPropagateChildren is set)
  {"CreateProcessW",reinterpret_cast<PVOID*>(&originalCreateProcessW),reinterpret_cast<PVOID>(&observedCreateProcessW),kernelbase,kernel32,false,0,0,0},
  {"CreateProcessA",reinterpret_cast<PVOID*>(&originalCreateProcessA),reinterpret_cast<PVOID>(&observedCreateProcessA),kernelbase,kernel32,false,0,0,0},
  // Extended runtime/CRT hooks (indices 24..32, optional when payloadFlagExtendedRuntime is set)
  {"RtlQueryTimeZoneInformation",reinterpret_cast<PVOID*>(&originalRtlQueryTimeZoneInformation),reinterpret_cast<PVOID>(&observedRtlQueryTimeZoneInformation),ntdll,nullptr,true,0,0,1u<<0},
  {"_tzset",reinterpret_cast<PVOID*>(&originalCrtTzset),reinterpret_cast<PVOID>(&observedCrtTzset),ucrtbase,msvcrt,true,0,0,1u<<1},
  {"_localtime64_s",reinterpret_cast<PVOID*>(&originalCrtLocaltime64S),reinterpret_cast<PVOID>(&observedCrtLocaltime64S),ucrtbase,msvcrt,true,0,0,1u<<2},
  {"_localtime64",reinterpret_cast<PVOID*>(&originalCrtLocaltime64),reinterpret_cast<PVOID>(&observedCrtLocaltime64),ucrtbase,msvcrt,true,0,0,1u<<3},
  {"_localtime32_s",reinterpret_cast<PVOID*>(&originalCrtLocaltime32S),reinterpret_cast<PVOID>(&observedCrtLocaltime32S),ucrtbase,msvcrt,true,0,0,1u<<4},
  {"_mktime64",reinterpret_cast<PVOID*>(&originalCrtMktime64),reinterpret_cast<PVOID>(&observedCrtMktime64),ucrtbase,msvcrt,true,0,0,1u<<5},
  {"_get_timezone",reinterpret_cast<PVOID*>(&originalCrtGetTimezone),reinterpret_cast<PVOID>(&observedCrtGetTimezone),ucrtbase,msvcrt,true,0,0,1u<<6},
  {"_get_daylight",reinterpret_cast<PVOID*>(&originalCrtGetDaylight),reinterpret_cast<PVOID>(&observedCrtGetDaylight),ucrtbase,msvcrt,true,0,0,1u<<7},
  {"_get_dstbias",reinterpret_cast<PVOID*>(&originalCrtGetDstbias),reinterpret_cast<PVOID>(&observedCrtGetDstbias),ucrtbase,msvcrt,true,0,0,1u<<8},
  {nullptr,nullptr,nullptr,nullptr,nullptr,true,0,0,0}
 };
 const bool wantReg=(p->flags&payloadFlagTraceRegistry)!=0;
 const bool wantChild=(p->flags&payloadFlagPropagateChildren)!=0;
 const bool wantExt=(p->flags&payloadFlagExtendedRuntime)!=0;
 constexpr DWORD kMaxActive=40;
 PVOID activeTargets[kMaxActive]{};
 PVOID* activePtrs[kMaxActive]{};
 PVOID activeDetours[kMaxActive]{};
 DWORD activeCount=0,coreMask=0,regMask=0,extMask=0;
 auto addHook=[&](const HookEntry& e)->bool{
  if(activeCount>=kMaxActive)return false;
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
  coreMask|=e.coreBit;
  regMask|=e.regBit;
  extMask|=e.extBit;
  return true;
 };
 for(DWORD i=0;i<requiredCoreApiCount;++i){
  if(!addHook(allEntries[i])){
   if(isRoot){shared->hookError=ERROR_PROC_NOT_FOUND;InterlockedExchange(&shared->ready,-1);}
   shared->processes[procSlot].hookError=ERROR_PROC_NOT_FOUND;InterlockedExchange(&shared->processes[procSlot].ready,-1);
   return FALSE;
  }
 }
 // Optional Win8+ Win32 APIs (never fail DllMain if absent on OS build)
 for(DWORD i=requiredCoreApiCount;i<coreApiCount;++i){
  addHook(allEntries[i]);
 }
 if(wantReg){
  for(DWORD i=12;i<=21;++i){
   if(!addHook(allEntries[i])){
    if(isRoot){shared->hookError=ERROR_PROC_NOT_FOUND;InterlockedExchange(&shared->ready,-1);}
    shared->processes[procSlot].hookError=ERROR_PROC_NOT_FOUND;InterlockedExchange(&shared->processes[procSlot].ready,-1);
    return FALSE;
   }
  }
 }
 if(wantChild){
  for(DWORD i=22;i<=23;++i){
   addHook(allEntries[i]);
  }
 }
 if(wantExt){
  for(DWORD i=24;i<=32;++i){
   addHook(allEntries[i]); // Strictly optional: attach whichever runtime/CRT modules are already loaded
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
 InterlockedExchange(&g_attachedWin8Mask,static_cast<LONG>(coreMask&~requiredCoreApisMask));
 InterlockedExchange(&g_attachedExtMask,static_cast<LONG>(extMask));
 shared->processes[procSlot].hookedApiMask=coreMask;
 shared->processes[procSlot].hookedRegMask=regMask;
 shared->processes[procSlot].hookedExtApiMask=extMask;
 if(isRoot){
  shared->hookedApiMask=coreMask;
  shared->hookedRegMask=regMask;
  shared->hookedExtApiMask=extMask;
 }else{
  InterlockedOr(reinterpret_cast<volatile LONG*>(&shared->hookedApiMask),static_cast<LONG>(coreMask));
  InterlockedOr(reinterpret_cast<volatile LONG*>(&shared->hookedExtApiMask),static_cast<LONG>(extMask));
 }

 // Record main EXE span so callerModule resolves even when a fast-exiting launcher/child misses Toolhelp.
 recordMainImageSpan();

 // WP3 (B01 & B03): Register LdrRegisterDllNotification for ephemeral DLL spans & late-loaded CRT hooks.
 if(ntdll){
  auto pRegister=reinterpret_cast<FnLdrRegisterDllNotification>(GetProcAddress(ntdll,"LdrRegisterDllNotification"));
  if(pRegister){
   pRegister(0,onLdrDllNotification,nullptr,&g_ldrCookie);
  }
 }

 if(isRoot){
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
