#pragma once
#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>
namespace analyzer::m1 {
inline constexpr GUID payloadGuid={0xa8436b7f,0xc25d,0x4dca,{0x8c,0xfe,0x29,0xd4,0x6d,0xe7,0xa2,0x01}};
inline constexpr DWORD magic=0x314d5a54,version=5;
inline constexpr char profileId[]="v11-win32-tz-5";
inline constexpr DWORD requiredCoreApiCount=10,coreApiCount=12,extApiCount=9,apiCount=coreApiCount+extApiCount;
inline constexpr DWORD requiredCoreApisMask=(1u<<requiredCoreApiCount)-1u;
inline constexpr DWORD allApisMask=requiredCoreApisMask;
inline constexpr DWORD allCoreApisMask=(1u<<coreApiCount)-1u;
inline constexpr DWORD allExtApisMask=(1u<<extApiCount)-1u;
inline constexpr DWORD regApiCount=9,allRegApisMask=(1u<<regApiCount)-1u;
inline constexpr DWORD payloadFlagOpenOnReady=1u;
inline constexpr DWORD payloadFlagTraceRegistry=2u;
inline constexpr DWORD payloadFlagPropagateChildren=4u;
inline constexpr DWORD payloadFlagExtendedRuntime=8u;
inline constexpr DWORD payloadFlagPropagateCrossArch=16u;
inline constexpr BYTE slotFlagReturnAddress=1u;
inline constexpr BYTE regFlagReturnAddress=1u;
inline constexpr BYTE regFlagValueName=2u;
inline constexpr BYTE regCatTimeZoneInfo=1u;
inline constexpr BYTE regCatTimeZones=2u;
inline constexpr DWORD mappingBytes=262144,queueSlots=256,regQueueSlots=128,maxTrackedProcesses=64,moduleSpanSlots=256;
inline constexpr bool wireApiHasTimezoneArg(DWORD api) noexcept {return api>=3&&api<=7;}

struct alignas(8) Slot {
 DWORD length,api;BYTE nonce[16];DWORD pid,tid;
 std::uint64_t creation,sequence,qpc,window;
 BYTE argument,flags,pad[6];
 std::uint64_t returnAddress;
 BYTE reserved[16];
};
static_assert(sizeof(Slot)==96 && std::is_trivially_copyable_v<Slot>);

struct alignas(8) RegSlot {
 DWORD length,regApi;BYTE nonce[16];DWORD pid,tid;
 std::uint64_t creation,sequence,qpc,window;
 BYTE keyCategory,flags,pad[6];
 std::uint64_t returnAddress;
 char subPath[112];
 char valueName[64];
};
static_assert(sizeof(RegSlot)==256 && std::is_trivially_copyable_v<RegSlot>);

struct alignas(8) ProcessRecord {
 DWORD pid,parentPid;
 std::uint64_t creation;
 DWORD arch,hookError;
 DWORD hookedApiMask,hookedRegMask;
 volatile LONG ready,startupOpened;
 DWORD hookedExtApiMask;
 volatile LONG exited;
 volatile LONG tzEnvPresent;
 DWORD pad1;
};
static_assert(sizeof(ProcessRecord)==56);

struct alignas(8) ModuleSpanSlot {
 DWORD pid,pad0;
 std::uint64_t creation;
 std::uint64_t baseAddress;
 std::uint64_t imageSize;
 std::uint64_t loadQpc;
 char name[64];
 char path[256];
};
static_assert(sizeof(ModuleSpanSlot)==360 && std::is_trivially_copyable_v<ModuleSpanSlot>);

struct alignas(8) CrossArchRequest {
 volatile LONG state; // 0=idle, 1=pending, 2=succeeded, 3=failed
 DWORD childPid;
 DWORD parentPid;
 DWORD childArch;
 std::uint64_t childCreation;
 std::uint64_t pad0;
};
static_assert(sizeof(CrossArchRequest)==32 && std::is_trivially_copyable_v<CrossArchRequest>);

#pragma warning(push)
#pragma warning(disable:4324)
struct alignas(8) Shared {
 DWORD magic,version;BYTE nonce[16];DWORD expectedPid,expectedArch;
 std::uint64_t creation;char buildId[65],profile[32];BYTE padA[7];
 DWORD readyPid,readyReserved;std::uint64_t readyCreation;BYTE readyNonce[16];
 char readyBuild[65],readyProfile[32];BYTE padB[7];
 DWORD hookError,hookedApiMask,hookedRegMask,hookedExtApiMask;
 DWORD flags,padFlags;
 alignas(8) volatile LONG ready,gate,inflight,lock,startupOpened,regLock,processCount,padLong0;
 alignas(8) volatile LONG moduleSpanLock,crossArchLock,tzEnvPresent,padLong1;
 alignas(8) volatile LONG64 dllOpenedQpc;
 alignas(8) volatile LONG64 produced,enqueued,consumed,droppedKnown,queueLoss,contentionLoss,nextSequence;
 alignas(8) volatile LONG64 regProduced,regEnqueued,regConsumed,regDroppedKnown,regQueueLoss,regContentionLoss,regNextSequence;
 alignas(8) volatile LONG64 childAttempted,childSucceeded,childSkipped;
 alignas(8) volatile LONG64 childSkippedByCig,childSkippedByCrossArch,childSkippedByTableFull,childSkippedByOther;
 DWORD head,tail,count,regHead,regTail,regCount;std::uint64_t window;
 DWORD moduleSpanWriteIdx,moduleSpanCount;
 CrossArchRequest crossArchReq;
 ProcessRecord processes[maxTrackedProcesses];
 Slot slots[queueSlots];
 RegSlot regSlots[regQueueSlots];
 ModuleSpanSlot moduleSpans[moduleSpanSlots];
};
#pragma warning(pop)
static_assert(sizeof(Shared)<mappingBytes && offsetof(Shared,produced)%8==0 && offsetof(Shared,dllOpenedQpc)%8==0 && offsetof(Shared,regProduced)%8==0);

struct alignas(8) Payload {
 DWORD magic,version;std::uint64_t mappingHandle;BYTE nonce[16];DWORD pid,flags;
 std::uint64_t creation;char buildId[65],profile[32];BYTE padA[3];wchar_t dllPath[1024];DWORD padEnd;
};
static_assert(sizeof(Payload)==2200 && std::is_trivially_copyable_v<Payload>);

inline bool tryLock(volatile LONG* lk) noexcept {return InterlockedCompareExchange(lk,1,0)==0;}
inline void unlock(volatile LONG* lk) noexcept {InterlockedExchange(lk,0);}
inline bool tryLock(Shared* s) noexcept {return tryLock(&s->lock);}
inline void unlock(Shared* s) noexcept {unlock(&s->lock);}
inline LONG read32(volatile LONG* n) noexcept {return InterlockedCompareExchange(n,0,0);}
inline LONG64 read64(volatile LONG64* n) noexcept {return InterlockedCompareExchange64(n,0,0);}
inline LONG64 atomicInc64(volatile LONG64* n) noexcept {
 for(;;){LONG64 cur=InterlockedCompareExchange64(n,0,0);if(InterlockedCompareExchange64(n,cur+1,cur)==cur)return cur+1;}
}
inline LONG64 atomicSet64(volatile LONG64* n,LONG64 v) noexcept {
 for(;;){LONG64 cur=InterlockedCompareExchange64(n,0,0);if(InterlockedCompareExchange64(n,v,cur)==cur)return cur;}
}

inline void recordEntry(Shared* s,DWORD pid,std::uint64_t creation,DWORD api=0,BYTE argument=0,std::uint64_t returnAddress=0) noexcept {
 InterlockedIncrement(&s->inflight);
 if(read32(&s->gate)!=1){InterlockedDecrement(&s->inflight);return;}
 atomicInc64(&s->produced);
 if(!tryLock(&s->lock)){
  atomicInc64(&s->contentionLoss);atomicInc64(&s->droppedKnown);
 }else{
  if(s->count>=queueSlots){
   atomicInc64(&s->queueLoss);atomicInc64(&s->droppedKnown);
  }else{
   Slot e{};e.length=sizeof(Slot);e.api=api;memcpy(e.nonce,s->nonce,16);
   e.pid=pid;e.tid=GetCurrentThreadId();e.creation=creation;
   e.sequence=static_cast<std::uint64_t>(atomicInc64(&s->nextSequence));
   LARGE_INTEGER q{};QueryPerformanceCounter(&q);e.qpc=static_cast<std::uint64_t>(q.QuadPart);e.window=s->window;
   e.argument=argument;e.flags=returnAddress?slotFlagReturnAddress:0;e.returnAddress=returnAddress;
   s->slots[s->head]=e;s->head=(s->head+1)%queueSlots;++s->count;atomicInc64(&s->enqueued);
  }unlock(&s->lock);
 }
 InterlockedDecrement(&s->inflight);
}
inline void recordEntry(Shared* s,DWORD api,BYTE argument,std::uint64_t returnAddress) noexcept {
 recordEntry(s,s->expectedPid,s->creation,api,argument,returnAddress);
}
inline void recordEntry(Shared* s,DWORD api=0,BYTE argument=0) noexcept {
 recordEntry(s,s->expectedPid,s->creation,api,argument,0);
}

inline void recordRegEntry(Shared* s,DWORD pid,std::uint64_t creation,DWORD regApi,BYTE category,const char* subPath,const char* valueName,std::uint64_t returnAddress=0) noexcept {
 InterlockedIncrement(&s->inflight);
 if(read32(&s->gate)!=1){InterlockedDecrement(&s->inflight);return;}
 atomicInc64(&s->regProduced);
 if(!tryLock(&s->regLock)){
  atomicInc64(&s->regContentionLoss);atomicInc64(&s->regDroppedKnown);
 }else{
  if(s->regCount>=regQueueSlots){
   atomicInc64(&s->regQueueLoss);atomicInc64(&s->regDroppedKnown);
  }else{
   RegSlot e{};e.length=sizeof(RegSlot);e.regApi=regApi;memcpy(e.nonce,s->nonce,16);
   e.pid=pid;e.tid=GetCurrentThreadId();e.creation=creation;
   e.sequence=static_cast<std::uint64_t>(atomicInc64(&s->regNextSequence));
   LARGE_INTEGER q{};QueryPerformanceCounter(&q);e.qpc=static_cast<std::uint64_t>(q.QuadPart);e.window=s->window;
   e.keyCategory=category;e.flags=returnAddress?regFlagReturnAddress:0;e.returnAddress=returnAddress;
   if(subPath){
    std::size_t i=0;for(;i+1<sizeof(e.subPath)&&subPath[i];++i)e.subPath[i]=subPath[i];
    e.subPath[i]='\0';
   }
   if(valueName&&valueName[0]){
    e.flags|=regFlagValueName;
    std::size_t i=0;for(;i+1<sizeof(e.valueName)&&valueName[i];++i)e.valueName[i]=valueName[i];
    e.valueName[i]='\0';
   }
   s->regSlots[s->regHead]=e;s->regHead=(s->regHead+1)%regQueueSlots;++s->regCount;atomicInc64(&s->regEnqueued);
  }unlock(&s->regLock);
 }
 InterlockedDecrement(&s->inflight);
}

inline void recordModuleSpan(Shared* s,DWORD pid,std::uint64_t creation,std::uint64_t baseAddr,std::uint64_t imageSize,const char* nameUtf8,const char* pathUtf8) noexcept {
 if(!s||!baseAddr||!imageSize||!nameUtf8||!nameUtf8[0])return;
 if(!tryLock(&s->moduleSpanLock))return;
 ModuleSpanSlot e{};
 e.pid=pid;e.creation=creation;e.baseAddress=baseAddr;e.imageSize=imageSize;
 LARGE_INTEGER q{};QueryPerformanceCounter(&q);e.loadQpc=static_cast<std::uint64_t>(q.QuadPart);
 std::size_t i=0;for(;i+1<sizeof(e.name)&&nameUtf8[i];++i)e.name[i]=nameUtf8[i];e.name[i]='\0';
 if(pathUtf8){
  std::size_t j=0;for(;j+1<sizeof(e.path)&&pathUtf8[j];++j)e.path[j]=pathUtf8[j];e.path[j]='\0';
 }
 s->moduleSpans[s->moduleSpanWriteIdx%moduleSpanSlots]=e;
 ++s->moduleSpanWriteIdx;
 if(s->moduleSpanCount<moduleSpanSlots)++s->moduleSpanCount;
 unlock(&s->moduleSpanLock);
}

inline bool knownProcess(const Shared& s,DWORD pid,std::uint64_t creation) noexcept {
 if(pid==s.expectedPid&&creation==s.creation)return true;
 const LONG count=s.processCount;
 const DWORD n=count>0?(static_cast<DWORD>(count)<maxTrackedProcesses?static_cast<DWORD>(count):maxTrackedProcesses):0;
 for(DWORD i=0;i<n;++i){
  if(s.processes[i].pid==pid&&s.processes[i].creation==creation)return true;
 }
 return false;
}

inline bool validSlot(const Slot& e,const Shared& s,std::uint64_t previous,std::uint64_t opened,std::uint64_t closed=UINT64_MAX){
 const BYTE zeroPad[6]{};const BYTE zeroRes[16]{};
 const bool argument=wireApiHasTimezoneArg(e.api)?(e.argument==1||e.argument==2):e.argument==0;
 const bool flagsOk=e.flags==0||(e.flags==slotFlagReturnAddress&&e.returnAddress!=0);
 const bool addrOk=e.flags==slotFlagReturnAddress||e.returnAddress==0;
 return e.length==sizeof(Slot)&&e.api<apiCount&&argument&&flagsOk&&addrOk&&!memcmp(e.pad,zeroPad,6)&&!memcmp(e.reserved,zeroRes,16)&&!memcmp(e.nonce,s.nonce,16)&&knownProcess(s,e.pid,e.creation)&&e.tid>0&&e.sequence==previous+1&&e.window==s.window&&e.qpc>=opened&&e.qpc<=closed;
}

inline bool validRegSlot(const RegSlot& e,const Shared& s,std::uint64_t previous,std::uint64_t opened,std::uint64_t closed=UINT64_MAX){
 const BYTE zeroPad[6]{};
 const bool catOk=e.keyCategory==regCatTimeZoneInfo||e.keyCategory==regCatTimeZones;
 const bool flagsOk=(e.flags&~(regFlagReturnAddress|regFlagValueName))==0&&(((e.flags&regFlagReturnAddress)!=0)==(e.returnAddress!=0));
 const bool nulOk=e.subPath[sizeof(e.subPath)-1]=='\0'&&e.valueName[sizeof(e.valueName)-1]=='\0';
 return e.length==sizeof(RegSlot)&&e.regApi<regApiCount&&catOk&&flagsOk&&nulOk&&!memcmp(e.pad,zeroPad,6)&&!memcmp(e.nonce,s.nonce,16)&&knownProcess(s,e.pid,e.creation)&&e.tid>0&&e.sequence==previous+1&&e.window==s.window&&e.qpc>=opened&&e.qpc<=closed;
}
}
