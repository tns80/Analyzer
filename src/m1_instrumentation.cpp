#include "m1_wire.h"
#include "m1_build_identity.h"
#include <detours.h>
namespace {
analyzer::m1::Shared* shared=nullptr;
void (WINAPI* originalGetLocalTime)(LPSYSTEMTIME)=GetLocalTime;
void WINAPI observedGetLocalTime(LPSYSTEMTIME output){
 const DWORD saved=GetLastError();
 if(shared)analyzer::m1::recordEntry(shared);
 SetLastError(saved);
 originalGetLocalTime(output);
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
 LONG error=DetourTransactionBegin();
 if(error==NO_ERROR){error=DetourUpdateThread(GetCurrentThread());if(error==NO_ERROR)error=DetourAttach(reinterpret_cast<PVOID*>(&originalGetLocalTime),observedGetLocalTime);
  if(error==NO_ERROR)error=DetourTransactionCommit();else DetourTransactionAbort();}
 shared->hookError=static_cast<DWORD>(error);
 if(error!=NO_ERROR){InterlockedExchange(&shared->ready,-1);return FALSE;}
 shared->readyPid=p->pid;shared->readyCreation=creation;memcpy(shared->readyNonce,p->nonce,16);
 memcpy(shared->readyBuild,M1_BUILD_ID,sizeof(M1_BUILD_ID));memcpy(shared->readyProfile,profileId,sizeof(profileId));
 InterlockedExchange(&shared->ready,1);
 return TRUE;
}
