#pragma once
#include "m1_api_hooks.h"
namespace analyzer::m1 {
// Zero-heap, strictly whitelisted Windows timezone registry matcher & 512-slot LRU handle lineage table.
inline constexpr std::size_t regTableCapacity=512;
struct TrackedRegKey {
 HKEY handle;
 BYTE category;
 std::uint64_t lastUsedSeq;
 char subPath[112];
};
struct RegLineageTable {
 volatile LONG lock=0;
 std::uint64_t seqCounter=0;
 TrackedRegKey entries[regTableCapacity]{};
 void clear() noexcept {
  while(!tryLock(&lock)){}
  seqCounter=0;
  memset(entries,0,sizeof(entries));
  unlock(&lock);
 }
 void track(HKEY h,BYTE category,const char* subPath) noexcept {
  if(!h||category==0)return;
  if(!tryLock(&lock))return;
  std::size_t slot=regTableCapacity;
  std::size_t lruSlot=0;
  std::uint64_t lruSeq=UINT64_MAX;
  for(std::size_t i=0;i<regTableCapacity;++i){
   if(entries[i].handle==h){slot=i;break;}
   if(!entries[i].handle){
    if(slot==regTableCapacity)slot=i;
   }else if(entries[i].lastUsedSeq<lruSeq){
    lruSeq=entries[i].lastUsedSeq;
    lruSlot=i;
   }
  }
  if(slot==regTableCapacity)slot=lruSlot; // Evict least-recently-used slot when full; never allocate.
  entries[slot].handle=h;
  entries[slot].category=category;
  entries[slot].lastUsedSeq=++seqCounter;
  memset(entries[slot].subPath,0,sizeof(entries[slot].subPath));
  if(subPath){
   for(std::size_t i=0;i+1<sizeof(entries[slot].subPath)&&subPath[i];++i)entries[slot].subPath[i]=subPath[i];
  }
  unlock(&lock);
 }
 bool lookup(HKEY h,BYTE& category,char (&subPath)[112]) noexcept {
  if(!h)return false;
  if(!tryLock(&lock))return false;
  bool found=false;
  for(std::size_t i=0;i<regTableCapacity;++i){
   if(entries[i].handle==h){
    category=entries[i].category;
    entries[i].lastUsedSeq=++seqCounter;
    memcpy(subPath,entries[i].subPath,sizeof(subPath));
    found=true;break;
   }
  }
  unlock(&lock);
  return found;
 }
 void untrack(HKEY h) noexcept {
  if(!h)return;
  if(!tryLock(&lock))return;
  for(std::size_t i=0;i<regTableCapacity;++i){
   if(entries[i].handle==h){
    entries[i].handle=nullptr;
    entries[i].category=0;
    entries[i].lastUsedSeq=0;
    entries[i].subPath[0]='\0';
   }
  }
  unlock(&lock);
 }
};

struct NtUnicodeString {
 USHORT Length;
 USHORT MaximumLength;
 PWSTR Buffer;
};
struct NtObjectAttributes {
 ULONG Length;
 HANDLE RootDirectory;
 NtUnicodeString* ObjectName;
 ULONG Attributes;
 PVOID SecurityDescriptor;
 PVOID SecurityQualityOfService;
};
struct NtKeyNameInformation {
 ULONG NameLength;
 WCHAR Name[1];
};
using FnNtQueryKey=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);
using FnNtOpenKey=LONG(NTAPI*)(PHANDLE,ACCESS_MASK,NtObjectAttributes*);
using FnNtOpenKeyEx=LONG(NTAPI*)(PHANDLE,ACCESS_MASK,NtObjectAttributes*,ULONG);
using FnNtQueryValueKey=LONG(NTAPI*)(HANDLE,NtUnicodeString*,ULONG,PVOID,ULONG,PULONG);

inline char regLowerAscii(char c) noexcept {return (c>='A'&&c<='Z')?static_cast<char>(c+('a'-'A')):c;}
inline bool regStartsWithI(const char* s,const char* prefix,std::size_t& prefixLen) noexcept {
 std::size_t i=0;
 for(;prefix[i];++i){
  if(!s[i]||regLowerAscii(s[i])!=regLowerAscii(prefix[i]))return false;
 }
 prefixLen=i;
 return true;
}
inline void regSanitizeWide(LPCWSTR src,char* dst,std::size_t cap) noexcept {
 if(!cap)return;
 dst[0]='\0';
 if(!src)return;
 std::size_t out=0;
 for(std::size_t i=0;src[i]&&out+1<cap;++i){
  const wchar_t wc=src[i];
  dst[out++]=(wc>=0x20&&wc<=0x7e)?static_cast<char>(wc):'?';
 }
 dst[out]='\0';
}
inline void regSanitizeWideLen(const wchar_t* src,std::size_t chars,char* dst,std::size_t cap) noexcept {
 if(!cap)return;
 dst[0]='\0';
 if(!src||!chars)return;
 std::size_t out=0;
 for(std::size_t i=0;i<chars&&out+1<cap;++i){
  const wchar_t wc=src[i];
  if(wc==L'\0')break;
  dst[out++]=(wc>=0x20&&wc<=0x7e)?static_cast<char>(wc):'?';
 }
 dst[out]='\0';
}
inline void regSanitizeAnsi(LPCSTR src,char* dst,std::size_t cap) noexcept {
 if(!cap)return;
 dst[0]='\0';
 if(!src)return;
 std::size_t out=0;
 for(std::size_t i=0;src[i]&&out+1<cap;++i){
  const unsigned char c=static_cast<unsigned char>(src[i]);
  dst[out++]=(c>=0x20&&c<=0x7e)?static_cast<char>(c):'?';
 }
 dst[out]='\0';
}

// Match strict HKLM timezone subtrees:
// 1. SYSTEM\CurrentControlSet\Control\TimeZoneInformation (or SYSTEM\ControlSetNNN\Control\TimeZoneInformation)
// 2. SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones (and subkeys)
inline bool matchWhitelistedHklmSubkey(const char* raw,BYTE& category,char (&outSubPath)[112]) noexcept {
 category=0;outSubPath[0]='\0';
 if(!raw||!raw[0])return false;
 while(*raw=='\\')++raw;
 const char* suffix=nullptr;
 std::size_t len=0;
 if(regStartsWithI(raw,"system\\currentcontrolset\\control\\timezoneinformation",len)){
  if(raw[len]=='\0'||raw[len]=='\\'){category=regCatTimeZoneInfo;suffix=raw[len]=='\\'?raw+len+1:"";}
 }else if(regStartsWithI(raw,"system\\controlset",len)){
  if(raw[len]>='0'&&raw[len]<='9'&&raw[len+1]>='0'&&raw[len+1]<='9'&&raw[len+2]>='0'&&raw[len+2]<='9'){
   std::size_t len2=0;
   if(regStartsWithI(raw+len+3,"\\control\\timezoneinformation",len2)){
    const char* rest=raw+len+3+len2;
    if(*rest=='\0'||*rest=='\\'){category=regCatTimeZoneInfo;suffix=*rest=='\\'?rest+1:"";}
   }
  }
 }else if(regStartsWithI(raw,"software\\microsoft\\windows nt\\currentversion\\time zones",len)){
  if(raw[len]=='\0'||raw[len]=='\\'){category=regCatTimeZones;suffix=raw[len]=='\\'?raw+len+1:"";}
 }
 if(!category)return false;
 while(suffix&&*suffix=='\\')++suffix;
 std::size_t out=0;
 if(suffix){
  for(std::size_t i=0;suffix[i]&&out+1<sizeof(outSubPath);++i)outSubPath[out++]=suffix[i];
 }
 outSubPath[out]='\0';
 return true;
}

inline bool matchWhitelistedKernelPath(const char* kernelPath,BYTE& category,char (&outSubPath)[112]) noexcept {
 category=0;outSubPath[0]='\0';
 if(!kernelPath||!kernelPath[0])return false;
 std::size_t prefLen=0;
 if(!regStartsWithI(kernelPath,"\\registry\\machine\\",prefLen))return false;
 return matchWhitelistedHklmSubkey(kernelPath+prefLen,category,outSubPath);
}

inline bool resolveWhitelistedByHandle(FnNtQueryKey ntQueryKey,HKEY hKey,BYTE& category,char (&outSubPath)[112],const char* extraSubKey=nullptr) noexcept {
 category=0;outSubPath[0]='\0';
 if(!ntQueryKey||!hKey)return false;
 alignas(8) BYTE buf[512]{};
 ULONG retLen=0;
 // KeyNameInformation = 3; zero heap allocation.
 const LONG st=ntQueryKey(static_cast<HANDLE>(hKey),3u,buf,static_cast<ULONG>(sizeof(buf)),&retLen);
 if(st!=0)return false;
 const auto* info=reinterpret_cast<const NtKeyNameInformation*>(buf);
 const std::size_t maxBytes=sizeof(buf)-offsetof(NtKeyNameInformation,Name);
 const std::size_t nameBytes=info->NameLength<maxBytes?info->NameLength:maxBytes;
 const std::size_t nameChars=nameBytes/sizeof(WCHAR);
 if(!nameChars)return false;
 char kernelPath[256]{};
 regSanitizeWideLen(info->Name,nameChars,kernelPath,sizeof(kernelPath));
 if(extraSubKey&&extraSubKey[0]){
  while(*extraSubKey=='\\')++extraSubKey;
  if(*extraSubKey){
   std::size_t cur=0;
   while(cur<sizeof(kernelPath)&&kernelPath[cur])++cur;
   if(cur>0&&cur+1<sizeof(kernelPath)&&kernelPath[cur-1]!='\\')kernelPath[cur++]='\\';
   for(std::size_t i=0;extraSubKey[i]&&cur+1<sizeof(kernelPath);++i)kernelPath[cur++]=extraSubKey[i];
   kernelPath[cur]='\0';
  }
 }
 return matchWhitelistedKernelPath(kernelPath,category,outSubPath);
}

inline bool resolveWhitelistedKey(RegLineageTable& table,HKEY hKey,const char* subKey,BYTE& category,char (&outSubPath)[112]) noexcept {
 category=0;outSubPath[0]='\0';
 if(hKey==HKEY_LOCAL_MACHINE){
  return matchWhitelistedHklmSubkey(subKey,category,outSubPath);
 }
 char parentSub[112]{};
 if(table.lookup(hKey,category,parentSub)){
  std::size_t out=0;
  for(std::size_t i=0;parentSub[i]&&out+1<sizeof(outSubPath);++i)outSubPath[out++]=parentSub[i];
  if(subKey&&subKey[0]){
   while(*subKey=='\\')++subKey;
   if(*subKey){
    if(out>0&&out+1<sizeof(outSubPath))outSubPath[out++]='\\';
    for(std::size_t i=0;subKey[i]&&out+1<sizeof(outSubPath);++i)outSubPath[out++]=subKey[i];
   }
  }
  outSubPath[out]='\0';
  return true;
 }
 return false;
}

inline thread_local std::uint32_t g_regHookDepth=0;
struct RegDepthGuard {
 bool top;
 RegDepthGuard() noexcept:top(g_regHookDepth++==0){}
 ~RegDepthGuard() noexcept{--g_regHookDepth;}
 RegDepthGuard(const RegDepthGuard&)=delete;
 RegDepthGuard& operator=(const RegDepthGuard&)=delete;
};

inline LSTATUS callRegOpenKeyExW(Shared* s,RegLineageTable& table,decltype(&RegOpenKeyExW) original,HKEY hKey,LPCWSTR lpSubKey,DWORD ulOptions,REGSAM samDesired,PHKEY phkResult,std::uint64_t caller,DWORD pid,std::uint64_t creation,FnNtQueryKey ntQueryKey=nullptr){
 RegDepthGuard guard;
 const LSTATUS st=original(hKey,lpSubKey,ulOptions,samDesired,phkResult);
 if(guard.top&&g_hookDepth==0&&s){
  const DWORD saved=GetLastError();
  char subBuf[256]{};regSanitizeWide(lpSubKey,subBuf,sizeof(subBuf));
  BYTE cat=0;char canonicalSub[112]{};
  bool matched=resolveWhitelistedKey(table,hKey,subBuf,cat,canonicalSub);
  if(!matched&&st==ERROR_SUCCESS&&phkResult&&*phkResult&&ntQueryKey){
   matched=resolveWhitelistedByHandle(ntQueryKey,*phkResult,cat,canonicalSub);
  }
  if(matched){
   if(st==ERROR_SUCCESS&&phkResult&&*phkResult)table.track(*phkResult,cat,canonicalSub);
   recordRegEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,0,cat,canonicalSub,nullptr,caller);
  }else if(st==ERROR_SUCCESS&&phkResult&&*phkResult){
   table.untrack(*phkResult);
  }
  SetLastError(saved);
 }
 return st;
}
inline LSTATUS callRegOpenKeyExA(Shared* s,RegLineageTable& table,decltype(&RegOpenKeyExA) original,HKEY hKey,LPCSTR lpSubKey,DWORD ulOptions,REGSAM samDesired,PHKEY phkResult,std::uint64_t caller,DWORD pid,std::uint64_t creation,FnNtQueryKey ntQueryKey=nullptr){
 RegDepthGuard guard;
 const LSTATUS st=original(hKey,lpSubKey,ulOptions,samDesired,phkResult);
 if(guard.top&&g_hookDepth==0&&s){
  const DWORD saved=GetLastError();
  char subBuf[256]{};regSanitizeAnsi(lpSubKey,subBuf,sizeof(subBuf));
  BYTE cat=0;char canonicalSub[112]{};
  bool matched=resolveWhitelistedKey(table,hKey,subBuf,cat,canonicalSub);
  if(!matched&&st==ERROR_SUCCESS&&phkResult&&*phkResult&&ntQueryKey){
   matched=resolveWhitelistedByHandle(ntQueryKey,*phkResult,cat,canonicalSub);
  }
  if(matched){
   if(st==ERROR_SUCCESS&&phkResult&&*phkResult)table.track(*phkResult,cat,canonicalSub);
   recordRegEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,1,cat,canonicalSub,nullptr,caller);
  }else if(st==ERROR_SUCCESS&&phkResult&&*phkResult){
   table.untrack(*phkResult);
  }
  SetLastError(saved);
 }
 return st;
}
inline LSTATUS callRegQueryValueExW(Shared* s,RegLineageTable& table,decltype(&RegQueryValueExW) original,HKEY hKey,LPCWSTR lpValueName,LPDWORD lpReserved,LPDWORD lpType,LPBYTE lpData,LPDWORD lpcbData,std::uint64_t caller,DWORD pid,std::uint64_t creation){
 RegDepthGuard guard;
 if(guard.top&&g_hookDepth==0&&s){
  const DWORD saved=GetLastError();
  BYTE cat=0;char canonicalSub[112]{};
  if(table.lookup(hKey,cat,canonicalSub)){
   char valBuf[64]{};regSanitizeWide(lpValueName,valBuf,sizeof(valBuf));
   recordRegEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,2,cat,canonicalSub,valBuf,caller);
  }
  SetLastError(saved);
 }
 return original(hKey,lpValueName,lpReserved,lpType,lpData,lpcbData);
}
inline LSTATUS callRegQueryValueExA(Shared* s,RegLineageTable& table,decltype(&RegQueryValueExA) original,HKEY hKey,LPCSTR lpValueName,LPDWORD lpReserved,LPDWORD lpType,LPBYTE lpData,LPDWORD lpcbData,std::uint64_t caller,DWORD pid,std::uint64_t creation){
 RegDepthGuard guard;
 if(guard.top&&g_hookDepth==0&&s){
  const DWORD saved=GetLastError();
  BYTE cat=0;char canonicalSub[112]{};
  if(table.lookup(hKey,cat,canonicalSub)){
   char valBuf[64]{};regSanitizeAnsi(lpValueName,valBuf,sizeof(valBuf));
   recordRegEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,3,cat,canonicalSub,valBuf,caller);
  }
  SetLastError(saved);
 }
 return original(hKey,lpValueName,lpReserved,lpType,lpData,lpcbData);
}
inline LSTATUS callRegGetValueW(Shared* s,RegLineageTable& table,decltype(&RegGetValueW) original,HKEY hKey,LPCWSTR lpSubKey,LPCWSTR lpValue,DWORD dwFlags,LPDWORD pdwType,PVOID pvData,LPDWORD pcbData,std::uint64_t caller,DWORD pid,std::uint64_t creation,FnNtQueryKey ntQueryKey=nullptr){
 RegDepthGuard guard;
 if(guard.top&&g_hookDepth==0&&s){
  const DWORD saved=GetLastError();
  char subBuf[256]{};regSanitizeWide(lpSubKey,subBuf,sizeof(subBuf));
  BYTE cat=0;char canonicalSub[112]{};
  bool matched=resolveWhitelistedKey(table,hKey,subBuf,cat,canonicalSub);
  if(!matched&&hKey!=HKEY_LOCAL_MACHINE&&ntQueryKey){
   matched=resolveWhitelistedByHandle(ntQueryKey,hKey,cat,canonicalSub,subBuf);
  }
  if(matched){
   char valBuf[64]{};regSanitizeWide(lpValue,valBuf,sizeof(valBuf));
   recordRegEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,4,cat,canonicalSub,valBuf,caller);
  }
  SetLastError(saved);
 }
 return original(hKey,lpSubKey,lpValue,dwFlags,pdwType,pvData,pcbData);
}
inline LSTATUS callRegGetValueA(Shared* s,RegLineageTable& table,decltype(&RegGetValueA) original,HKEY hKey,LPCSTR lpSubKey,LPCSTR lpValue,DWORD dwFlags,LPDWORD pdwType,PVOID pvData,LPDWORD pcbData,std::uint64_t caller,DWORD pid,std::uint64_t creation,FnNtQueryKey ntQueryKey=nullptr){
 RegDepthGuard guard;
 if(guard.top&&g_hookDepth==0&&s){
  const DWORD saved=GetLastError();
  char subBuf[256]{};regSanitizeAnsi(lpSubKey,subBuf,sizeof(subBuf));
  BYTE cat=0;char canonicalSub[112]{};
  bool matched=resolveWhitelistedKey(table,hKey,subBuf,cat,canonicalSub);
  if(!matched&&hKey!=HKEY_LOCAL_MACHINE&&ntQueryKey){
   matched=resolveWhitelistedByHandle(ntQueryKey,hKey,cat,canonicalSub,subBuf);
  }
  if(matched){
   char valBuf[64]{};regSanitizeAnsi(lpValue,valBuf,sizeof(valBuf));
   recordRegEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,5,cat,canonicalSub,valBuf,caller);
  }
  SetLastError(saved);
 }
 return original(hKey,lpSubKey,lpValue,dwFlags,pdwType,pvData,pcbData);
}
inline LSTATUS callRegCloseKey(RegLineageTable& table,decltype(&RegCloseKey) original,HKEY hKey){
 table.untrack(hKey);
 return original(hKey);
}

// Native NT registry probes (regApiId 6..8): guarded by RegDepthGuard + g_hookDepth so Win32 Reg* forwarding is suppressed.
inline bool resolveNtOpenKeyPath(FnNtQueryKey ntQueryKey,HANDLE openedHandle,NtObjectAttributes* oa,BYTE& category,char (&outSubPath)[112]) noexcept {
 if(ntQueryKey&&openedHandle&&resolveWhitelistedByHandle(ntQueryKey,reinterpret_cast<HKEY>(openedHandle),category,outSubPath)){
  return true;
 }
 if(!ntQueryKey&&oa&&oa->RootDirectory==nullptr&&oa->ObjectName&&oa->ObjectName->Buffer&&oa->ObjectName->Length>0){
  char kernelPath[256]{};
  regSanitizeWideLen(oa->ObjectName->Buffer,oa->ObjectName->Length/sizeof(WCHAR),kernelPath,sizeof(kernelPath));
  return matchWhitelistedKernelPath(kernelPath,category,outSubPath);
 }
 return false;
}
inline LONG callNtOpenKey(Shared* s,RegLineageTable& table,FnNtOpenKey original,PHANDLE keyHandle,ACCESS_MASK desiredAccess,NtObjectAttributes* objectAttributes,std::uint64_t caller,DWORD pid,std::uint64_t creation,FnNtQueryKey ntQueryKey=nullptr){
 RegDepthGuard guard;
 const LONG st=original(keyHandle,desiredAccess,objectAttributes);
 if(guard.top&&g_hookDepth==0&&s&&st==0&&keyHandle&&*keyHandle){
  const DWORD saved=GetLastError();
  BYTE cat=0;char canonicalSub[112]{};
  if(resolveNtOpenKeyPath(ntQueryKey,*keyHandle,objectAttributes,cat,canonicalSub)){
   table.track(reinterpret_cast<HKEY>(*keyHandle),cat,canonicalSub);
   recordRegEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,6,cat,canonicalSub,nullptr,caller);
  }else{
   table.untrack(reinterpret_cast<HKEY>(*keyHandle));
  }
  SetLastError(saved);
 }
 return st;
}
inline LONG callNtOpenKeyEx(Shared* s,RegLineageTable& table,FnNtOpenKeyEx original,PHANDLE keyHandle,ACCESS_MASK desiredAccess,NtObjectAttributes* objectAttributes,ULONG openOptions,std::uint64_t caller,DWORD pid,std::uint64_t creation,FnNtQueryKey ntQueryKey=nullptr){
 RegDepthGuard guard;
 const LONG st=original(keyHandle,desiredAccess,objectAttributes,openOptions);
 if(guard.top&&g_hookDepth==0&&s&&st==0&&keyHandle&&*keyHandle){
  const DWORD saved=GetLastError();
  BYTE cat=0;char canonicalSub[112]{};
  if(resolveNtOpenKeyPath(ntQueryKey,*keyHandle,objectAttributes,cat,canonicalSub)){
   table.track(reinterpret_cast<HKEY>(*keyHandle),cat,canonicalSub);
   recordRegEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,7,cat,canonicalSub,nullptr,caller);
  }else{
   table.untrack(reinterpret_cast<HKEY>(*keyHandle));
  }
  SetLastError(saved);
 }
 return st;
}
inline LONG callNtQueryValueKey(Shared* s,RegLineageTable& table,FnNtQueryValueKey original,HANDLE keyHandle,NtUnicodeString* valueName,ULONG infoClass,PVOID keyValueInfo,ULONG length,PULONG resultLength,std::uint64_t caller,DWORD pid,std::uint64_t creation){
 RegDepthGuard guard;
 if(guard.top&&g_hookDepth==0&&s&&keyHandle){
  const DWORD saved=GetLastError();
  BYTE cat=0;char canonicalSub[112]{};
  if(table.lookup(reinterpret_cast<HKEY>(keyHandle),cat,canonicalSub)){
   char valBuf[64]{};
   if(valueName&&valueName->Buffer&&valueName->Length>0){
    regSanitizeWideLen(valueName->Buffer,valueName->Length/sizeof(WCHAR),valBuf,sizeof(valBuf));
   }
   recordRegEntry(s,pid?pid:s->expectedPid,creation?creation:s->creation,8,cat,canonicalSub,valBuf,caller);
  }
  SetLastError(saved);
 }
 return original(keyHandle,valueName,infoClass,keyValueInfo,length,resultLength);
}
}
