// Test-executable-only allocation accounting; no replacement allocator in Analyzer.
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <cstdint>
#include <new>
#include <limits>
namespace {
std::atomic<size_t> liveBytes{0};
struct Allocation {void* base;size_t bytes;};
void* allocate(size_t n,size_t alignment){
 alignment=alignment<alignof(Allocation)?alignof(Allocation):alignment;
 if(n>std::numeric_limits<size_t>::max()-sizeof(Allocation)-alignment)throw std::bad_alloc();
 auto base=std::malloc(n+sizeof(Allocation)+alignment);if(!base)throw std::bad_alloc();
 auto raw=reinterpret_cast<uintptr_t>(base)+sizeof(Allocation);
 auto aligned=(raw+alignment-1)&~(uintptr_t(alignment)-1);
 auto header=reinterpret_cast<Allocation*>(aligned)-1;header->base=base;header->bytes=n;
 liveBytes.fetch_add(n,std::memory_order_relaxed);return reinterpret_cast<void*>(aligned);
}
void release(void* p)noexcept{if(!p)return;auto h=static_cast<Allocation*>(p)-1;liveBytes.fetch_sub(h->bytes,std::memory_order_relaxed);std::free(h->base);}
}
size_t liveCppBytes(){return liveBytes.load(std::memory_order_relaxed);}
void* operator new(size_t n){return allocate(n,alignof(std::max_align_t));}
void* operator new[](size_t n){return ::operator new(n);}
void operator delete(void* p)noexcept{release(p);}
void operator delete[](void* p)noexcept{release(p);}
void operator delete(void* p,size_t)noexcept{release(p);}
void operator delete[](void* p,size_t)noexcept{release(p);}
void* operator new(size_t n,std::align_val_t a){return allocate(n,static_cast<size_t>(a));}
void* operator new[](size_t n,std::align_val_t a){return ::operator new(n,a);}
void operator delete(void* p,std::align_val_t)noexcept{release(p);}
void operator delete[](void* p,std::align_val_t)noexcept{release(p);}
void operator delete(void* p,size_t,std::align_val_t)noexcept{release(p);}
void operator delete[](void* p,size_t,std::align_val_t)noexcept{release(p);}