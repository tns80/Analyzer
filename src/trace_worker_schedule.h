#pragma once
#include <cstddef>
#include <atomic>
#include <exception>
#include <stdexcept>
#include <thread>
#include <utility>
namespace analyzer::worker {
// Wire backpressure is independent of target preparation. Frozen limits stay in
// the caller; this predicate does not create, refill or enlarge an attempt queue.
inline bool mayPollNotices(std::size_t unacked,std::size_t queued) {
    return unacked==0 && queued==0;
}
// One callback message per poll. A recording message can open64 windows and
// an observed detach can close64 in the same turn, plus error/stop facts.
// Leave bounded headroom; enqueue still enforces the actual hard caps.
inline bool mayProgressNotices(std::size_t pending,std::size_t bytes) {
    return pending<=256-132 && bytes<=512*1024-128*1024;
}
// One owned operation at a time. Only the worker thread launches/joins/reads
// results. Publication is release/acquire; engine lifetime outlives join.
class OwnedPreparationTask {
public:
    ~OwnedPreparationTask(){join();}
    bool active()const{return thread_.joinable();}
    bool done()const{return done_.load(std::memory_order_acquire);}
    template<class F> void launch(F operation) {
        if(active())throw std::logic_error("preparation task already active");
        done_.store(false);error_=nullptr;
        thread_=std::thread([this,operation=std::move(operation)]()mutable {
            try{operation();}catch(...){error_=std::current_exception();}
            done_.store(true,std::memory_order_release);
        });
    }
    void finish(){join();if(error_)std::rethrow_exception(error_);}
    void join()noexcept{if(thread_.joinable())thread_.join();}
private:
    std::thread thread_;std::atomic<bool> done_=false;std::exception_ptr error_;
};
}
