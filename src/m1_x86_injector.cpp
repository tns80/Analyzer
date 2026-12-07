#include "m1_wire.h"
#include <detours.h>
#include <cstdlib>
#include <cstring>

static std::uint64_t parseHex(const char* s){
 if(!s||!s[0])return 0;
 char* end=nullptr;
 unsigned long long v=std::strtoull(s,&end,16);
 if(!end||*end!='\0')return 0;
 return static_cast<std::uint64_t>(v);
}

int main(int argc,char** argv){
 using namespace analyzer::m1;
 if(argc!=4)return ERROR_INVALID_PARAMETER;
 const auto procVal=parseHex(argv[1]);
 const auto mapVal=parseHex(argv[2]);
 const char* dllAscii=argv[3];
 if(!procVal||!mapVal||!dllAscii||!dllAscii[0])return ERROR_INVALID_PARAMETER;
 HANDLE hTarget=reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(procVal));
 HANDLE hMap=reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(mapVal));
 auto* view=static_cast<const Payload*>(MapViewOfFile(hMap,FILE_MAP_READ,0,0,sizeof(Payload)));
 if(!view){
  const DWORD err=GetLastError();
  CloseHandle(hMap);CloseHandle(hTarget);
  return static_cast<int>(err?err:ERROR_ACCESS_DENIED);
 }
 Payload payload{};
 std::memcpy(&payload,view,sizeof(Payload));
 UnmapViewOfFile(view);
 CloseHandle(hMap);
 if(payload.magic!=magic||payload.version!=version){
  CloseHandle(hTarget);
  return ERROR_INVALID_DATA;
 }
 LPCSTR dll=dllAscii;
 if(!DetourUpdateProcessWithDll(hTarget,&dll,1)){
  const DWORD err=GetLastError();
  CloseHandle(hTarget);
  return static_cast<int>(err?err:ERROR_GEN_FAILURE);
 }
 if(!DetourCopyPayloadToProcess(hTarget,payloadGuid,&payload,sizeof(payload))){
  const DWORD err=GetLastError();
  CloseHandle(hTarget);
  return static_cast<int>(err?err:ERROR_GEN_FAILURE);
 }
 CloseHandle(hTarget);
 return 0;
}
