#pragma once
// Compile-only unit/internal observability; never a BackendNotice/report field.
// Default builds erase calls AND arguments. No runtime path/script/address input.
#ifdef ANALYZER_N7_INTERNAL_PROGRESS
#include <cstdint>
#include <chrono>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
namespace analyzer::worker {
struct InternalProgressRecord {
    std::uint64_t ordinal,tickMs;
    std::string subject,stage,action;
    std::thread::id thread;
};
class InternalProgress {
public:
    using Sink=std::function<void(const InternalProgressRecord&)>;
    static void setSink(Sink sink){std::lock_guard lock(mutex_);sink_=std::move(sink);count_=0;truncated_=false;failures_=0;}
    static bool truncated(){std::lock_guard lock(mutex_);return truncated_;}
    static std::uint64_t sinkFailures(){std::lock_guard lock(mutex_);return failures_;}
    // Sink is non-reentrant, bounded, and must never call engine/native/wire APIs.
    static void mark(const std::string& subject,const char* stage,const char* action)noexcept {
        try{std::lock_guard lock(mutex_);if(!sink_)return;if(count_>=4096){truncated_=true;return;}
            sink_({++count_,static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()),subject,stage,action,std::this_thread::get_id()});
        }catch(...){std::lock_guard lock(mutex_);++failures_;/* Sink failure never changes engine semantics. */}
    }
private:
    inline static std::mutex mutex_;inline static Sink sink_;inline static std::uint64_t count_=0,failures_=0;inline static bool truncated_=false;
};
}
#define N7_PROGRESS(subject,stage,action) ::analyzer::worker::InternalProgress::mark(subject,stage,action)
#define N7_PROGRESS_CONTEXT(subject,stage) ,subject,stage
#define N7_PROGRESS_PARAMETERS ,const std::string& subject={},const char* stage="bounded_call"
#else
#define N7_PROGRESS(subject,stage,action) ((void)0)
#define N7_PROGRESS_CONTEXT(subject,stage)
#define N7_PROGRESS_PARAMETERS
#endif
