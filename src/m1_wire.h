#pragma once
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <type_traits>
namespace analyzer::m1 {
inline constexpr GUID payloadGuid={0xa8436b7f,0xc25d,0x4dca,{0x8c,0xfe,0x29,0xd4,0x6d,0xe7,0xa2,0x01}};
inline constexpr DWORD magic=0x314d5a54,version=2;
inline constexpr char profileId[]="v05-win32-tz-2";
inline constexpr DWORD apiCount=10,allApisMask=(1u<<apiCount)-1u;
inline constexpr DWORD payloadFlagOpenOnReady=1u;
inline constexpr BYTE slotFlagReturnAddress=1u;
inline constexpr DWORD mappingBytes=65536,queueSlots=256;
inline constexpr bool wireApiHasTimezoneArg(DWORD api) noexcept {return api>=3&&api<=7;}
struct alignas(8) Slot {
 DWORD length,api;BYTE nonce[16];DWORD pid,tid;
 std::uint64_t creation,sequence,qpc,window;
 BYTE argument,flags,pad[6];
 std::uint64_t returnAddress;
 BYTE reserved[16];
};
static_assert(sizeof(Slot)==96 && std::is_trivially_copyable_v<Slot>);
struct alignas(8) Shared {
 DWORD magic,version;BYTE nonce[16];DWORD expectedPid;DWORD reserved0;
 std::uint64_t creation;char buildId[65],profile[32];
 DWORD readyPid;std::uint64_t readyCreation;BYTE readyNonce[16];
 char readyBuild[65],readyProfile[32];DWORD hookError,hookedApiMask;
 alignas(8) volatile LONG ready,gate,inflight,lock,startupOpened;
 alignas(8) volatile LONG64 dllOpenedQpc;
 alignas(8) volatile LONG64 produced,enqueued,consumed,droppedKnown,queueLoss,contentionLoss,nextSequence;
 DWORD head,tail,count,reserved1;std::uint64_t window;
 Slot slots[queueSlots];
};
static_assert(sizeof(Shared)<mappingBytes && offsetof(Shared,produced)%8==0 && offsetof(Shared,dllOpenedQpc)%8==0);
struct Payload {
 DWORD magic,version;std::uint64_t mappingHandle;BYTE nonce[16];DWORD pid,flags;
 std::uint64_t creation;char buildId[65],profile[32];wchar_t dllPath[1024];
};
static_assert(std::is_trivially_copyable_v<Payload>);
inline bool tryLock(Shared* s){return InterlockedCompareExchange(&s->lock,1,0)==0;}
inline void unlock(Shared* s){InterlockedExchange(&s->lock,0);}
inline LONG64 read64(volatile LONG64* n){return InterlockedCompareExchange64(n,0,0);}
inline LONG read32(volatile LONG* n){return InterlockedCompareExchange(n,0,0);}
inline void recordEntry(Shared* s,DWORD api=0,BYTE argument=0,std::uint64_t returnAddress=0) noexcept {
 InterlockedIncrement(&s->inflight);
 if(read32(&s->gate)!=1){InterlockedDecrement(&s->inflight);return;}
 InterlockedIncrement64(&s->produced);
 if(!tryLock(s)){
  InterlockedIncrement64(&s->contentionLoss);InterlockedIncrement64(&s->droppedKnown);
 }else{
  if(s->count>=queueSlots){
   InterlockedIncrement64(&s->queueLoss);InterlockedIncrement64(&s->droppedKnown);
  }else{
   Slot e{};e.length=sizeof(Slot);e.api=api;memcpy(e.nonce,s->nonce,16);
   e.pid=s->expectedPid;e.tid=GetCurrentThreadId();e.creation=s->creation;
   e.sequence=static_cast<std::uint64_t>(++s->nextSequence);
   LARGE_INTEGER q{};QueryPerformanceCounter(&q);e.qpc=static_cast<std::uint64_t>(q.QuadPart);e.window=s->window;
   e.argument=argument;e.flags=returnAddress?slotFlagReturnAddress:0;e.returnAddress=returnAddress;
   s->slots[s->head]=e;s->head=(s->head+1)%queueSlots;++s->count;InterlockedIncrement64(&s->enqueued);
  }unlock(s);
 }
 InterlockedDecrement(&s->inflight);
}
inline bool validSlot(const Slot& e,const Shared& s,std::uint64_t previous,std::uint64_t opened,std::uint64_t closed=UINT64_MAX){
 const BYTE zeroPad[6]{};const BYTE zeroRes[16]{};
 const bool argument=wireApiHasTimezoneArg(e.api)?(e.argument==1||e.argument==2):e.argument==0;
 const bool flagsOk=e.flags==0||(e.flags==slotFlagReturnAddress&&e.returnAddress!=0);
 const bool addrOk=e.flags==slotFlagReturnAddress||e.returnAddress==0;
 return e.length==sizeof(Slot)&&e.api<apiCount&&argument&&flagsOk&&addrOk&&!memcmp(e.pad,zeroPad,6)&&!memcmp(e.reserved,zeroRes,16)&&!memcmp(e.nonce,s.nonce,16)&&e.pid==s.expectedPid&&e.creation==s.creation&&e.tid>0&&e.sequence==previous+1&&e.window==s.window&&e.qpc>=opened&&e.qpc<=closed;
}
}
