// Isolated no-target TEST_SEAM. No normalized ready/coverage/error/event inputs.
// Raw data packets stress the exact worker pump. Operations are OUR OWN pinned
// manager calls; this is not a second target lifecycle or simulated hook backend.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <frida-core.h>
#include <nlohmann/json.hpp>
#include "trace_worker_group.h"
#include <filesystem>
#include <fstream>
using ProbeJson=nlohmann::json;
using namespace analyzer::worker;
using ProbeClock=std::chrono::steady_clock;
struct ProbeState {
    ProbeClock::time_point epoch=ProbeClock::now();
    std::mutex mutex;ProbeJson timeline=ProbeJson::array();
    unsigned emitted=0,acked=0,maxPending=0,operationsStarted=0,operationsPublished=0;
    bool stop=false,allNativeBeforeDeadline=false,allACKBeforeDeadline=false;
    void mark(const char* stage,unsigned index=0) {
        std::lock_guard lock(mutex);
        timeline.push_back({{"stage",stage},{"index",index},{"ms",std::chrono::duration_cast<std::chrono::milliseconds>(ProbeClock::now()-epoch).count()}});
    }
    void internal(const InternalProgressRecord& r) {
        std::lock_guard lock(mutex);
        timeline.push_back({{"kind","PINNED_INTERNAL_PROGRESS"},{"ordinal",r.ordinal},{"stage",r.stage},{"action",r.action},
            {"subject",r.subject},{"ms",std::chrono::duration_cast<std::chrono::milliseconds>(ProbeClock::now()-epoch).count()}});
    }
};
static std::shared_ptr<ProbeState> probeState;
struct ProbeBlock {std::atomic<bool> entered=false,release=false;};
class RawPipeWorkload {
public:
    using Emit=BringupEngine::Emit;
    RawPipeWorkload(std::string,Emit emit):emit_(std::move(emit)),state_(probeState){}
    ~RawPipeWorkload() {
        if(block_)block_->release.store(true);
        for(auto& op:operations_)op.join();
        if(release_.joinable())release_.join();
        for(auto*& manager:managers_)if(manager){g_object_unref(manager);manager=nullptr;}
        state_->mark("shared_close_start");const auto complete=backend_.close();state_->mark(complete?"shared_close_done":"shared_close_unconfirmed");
    }
    bool closed()const{return false;} // No fake global sessionStopped; actual deadline terminates the workload.
    void prepare(const ProbeJson& body) {
        if(body!=ProbeJson{{"phase","prepare"}})throw std::runtime_error("PROTOCOL_ERROR");
        std::string detail;if(!backend_.open(detail))throw std::runtime_error(detail);
        prepared_=true;
#if defined(PIPE_PROBE_PREPARATION)
        state_->epoch=ProbeClock::now();state_->mark("prepare_start");
        block_=std::make_shared<ProbeBlock>();auto* source=g_idle_source_new();
        g_source_set_callback(source,[](gpointer data)->gboolean {
            auto block=*static_cast<std::shared_ptr<ProbeBlock>*>(data);block->entered.store(true);
            while(!block->release.load())Sleep(1);return FALSE;
        },new std::shared_ptr<ProbeBlock>(block_),[](gpointer data){delete static_cast<std::shared_ptr<ProbeBlock>*>(data);});
        g_source_attach(source,frida_get_main_context());g_source_unref(source);
        while(!block_->entered.load())Sleep(1);
        release_=std::thread([block=block_]{std::this_thread::sleep_for(std::chrono::milliseconds(2300));block->release.store(true);});
        for(unsigned i=0;i<4;++i)launch(i);
#if !defined(PIPE_PROBE_NO_BACKPRESSURE)
        for(unsigned i=0;i<120;++i)raw(i);
#endif
#elif defined(PIPE_PROBE_BOUNDS)
        // Current production enqueue checks must reject the257th raw packet.
        for(unsigned i=0;i<257;++i)raw(i);
#elif defined(PIPE_PROBE_BYTE_CAP)
        emit_("unitRawData",{{"kind","RAW_PIPE_WORKLOAD_NOT_NORMALIZED"},{"padding",std::string(512*1024+1,'x')}});
#endif
    }
    void record(const ProbeJson&){throw std::runtime_error("PROTOCOL_ERROR");}
    void stop(){state_->epoch=ProbeClock::now();state_->stop=true;state_->mark("stop_start");}
    void acknowledged(const std::string& opcode,const ProbeJson&,const std::string&) {
        if(opcode=="unitRawData") {
            ++state_->acked;state_->mark("raw_ack",state_->acked);
            if(state_->stop && state_->acked==120)state_->allACKBeforeDeadline=elapsed()<3000;
        }
    }
    void heartbeat(){} // Unit native managers have no target agent/lease recipient.
    void preparationFailed(const std::string& code,const std::string&){state_->mark(code.c_str());}
    void advancePreparation() {
#if defined(PIPE_PROBE_DECOUPLED)
        // TEST_ONLY research: move OWN operation initiation off the poll gate;
        // it does not change the product GroupEngine or wire/ACK limits.
        if(state_->stop && !launchedAll_) {launchedAll_=true;for(unsigned i=0;i<6;++i)launch(i);}
#endif
        for(unsigned i=0;i<6;++i)if(operations_[i].active() && operations_[i].done()) {
            operations_[i].finish();++state_->operationsPublished;state_->mark("native_result_published",i);
        }
        if(state_->operationsPublished==6)state_->allNativeBeforeDeadline=elapsed()<3000;
    }
    void poll() {
#if defined(PIPE_PROBE_PREPARATION)
        if(prepared_ && state_->acked==state_->emitted && !controlPolled_) {controlPolled_=true;state_->mark("post_drain_control_poll");}
#else
        if(state_->stop && next_<6) {
            const auto i=next_++;state_->mark("gated_work_poll",i);
#if !defined(PIPE_PROBE_DECOUPLED)
            launch(i);
#endif
            for(unsigned n=0;n<20;++n)raw(i*20+n);
        }
#endif
    }
private:
    Emit emit_;std::shared_ptr<ProbeState> state_;LocalBackend backend_;
    std::array<OwnedPreparationTask,6> operations_;
    std::array<FridaDeviceManager*,6> managers_{};
    std::shared_ptr<ProbeBlock> block_;std::thread release_;
    unsigned next_=0;bool launchedAll_=false,controlPolled_=false,prepared_=false;
    long long elapsed()const{return std::chrono::duration_cast<std::chrono::milliseconds>(ProbeClock::now()-state_->epoch).count();}
    void raw(unsigned index) {
        emit_("unitRawData",{{"kind","RAW_PIPE_WORKLOAD_NOT_NORMALIZED"},{"index",index}});
        ++state_->emitted;state_->maxPending=(std::max)(state_->maxPending,state_->emitted-state_->acked);
    }
    void launch(unsigned index) {
        managers_[index]=frida_device_manager_new();++state_->operationsStarted;state_->mark("native_start",index);
        operations_[index].launch([this,index] {
            GError* error=nullptr;
            boundedCall(2000,[&](GCancellable* cancel) {frida_device_manager_close_sync(managers_[index],cancel,&error);return 0;} N7_PROGRESS_CONTEXT("no-target-probe","own_manager_call"));
            state_->mark(error && g_error_matches(error,G_IO_ERROR,G_IO_ERROR_CANCELLED)?"native_cancelled_return":"native_return",index);
            g_clear_error(&error);
        });
    }
};
// Actual framing/envelope/Job validation/ACK/pump and mayPollNotices gate.
// Default instantiation still fixed GroupEngine; no TEST_ONLY runtime input.
#define main unused_product_entry
#include "../src/trace_worker.cpp"
#undef main
int main(int argc,char** argv) {
    if(argc!=5)return 2;
    BOOL inJob=FALSE;if(!IsProcessInJob(GetCurrentProcess(),nullptr,&inJob) || !inJob)return 2;
    probeState=std::make_shared<ProbeState>();std::string error;
    InternalProgress::setSink([state=probeState](const InternalProgressRecord& r){state->internal(r);});
    try {
        const auto input=parseHandle(argv[1]),output=parseHandle(argv[2]);
        if(input==output || !hexNonce(argv[4]))return 2;
        bringup<RawPipeWorkload>(input,output,argv[3],argv[4]);
    }catch(const std::exception& e){error=e.what();}
    const bool truncated=InternalProgress::truncated();const auto sinkErrors=InternalProgress::sinkFailures();InternalProgress::setSink({});
    std::wstring path(32768,L'\0');const auto n=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));
    if(!n || n>=path.size())return 3;path.resize(n);
    std::ofstream file(std::filesystem::path(path).parent_path()/(std::string("pipe-proof-")+argv[4]+".json"));
    ProbeJson result{{"kind","TEST_SEAM_NO_TARGET_RAW_PIPE"},{"error",error},{"emitted",probeState->emitted},{"acked",probeState->acked},
        {"maxPending",probeState->maxPending},{"operationsStarted",probeState->operationsStarted},{"operationsPublished",probeState->operationsPublished},
        {"nativeWorkBefore3s",probeState->allNativeBeforeDeadline},{"allACKBefore3s",probeState->allACKBeforeDeadline},{"timeline",probeState->timeline},
        {"sinkTruncated",truncated},{"sinkFailures",sinkErrors},{"targetAttach","NOT_RUN"},{"historicalNativeRootProved",false},{"completeTR028RepairCandidate",false}};
    file<<result.dump(2)<<'\n';return file && !truncated && sinkErrors==0?0:3;
}
