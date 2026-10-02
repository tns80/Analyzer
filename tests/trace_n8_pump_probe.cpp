// No target, no normalized notifications. Real owned manager operations emit raw
// unit data through the exact production pump, codec, sequence and ACK path.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <frida-core.h>
#include <nlohmann/json.hpp>
#include "trace_worker_group.h"
#include <filesystem>
#include <fstream>
using PJ=nlohmann::json;
using namespace analyzer::worker;
using PC=std::chrono::steady_clock;
struct N8Proof {
    PC::time_point epoch=PC::now();std::mutex mutex;PJ timeline=PJ::array();
    unsigned emitted=0,acked=0,started=0,published=0,maxFrames=0,maxRecords=0;
    std::size_t maxBytes=0;bool stopped=false,nativeClosed=false;
    void mark(const char* stage,unsigned index=0) {
        std::lock_guard lock(mutex);timeline.push_back({{"stage",stage},{"index",index},
            {"ms",std::chrono::duration_cast<std::chrono::milliseconds>(PC::now()-epoch).count()}});
    }
};
static std::shared_ptr<N8Proof> proof;
class N8RawWorkload {
public:
    using Emit=BringupEngine::Emit;
    N8RawWorkload(std::string,Emit emit):emit_(std::move(emit)),p_(proof){}
    ~N8RawWorkload(){for(auto& t:tasks_)t.join();close();}
    bool closed()const{return p_->nativeClosed;}
    void prepare(const PJ& b) {
        if(b!=PJ{{"phase","prepare"}})throw std::runtime_error("PROTOCOL_ERROR");
        std::string detail;if(!backend_.open(detail))throw std::runtime_error(detail);
#ifdef N8_PROOF_RECORD_CAP
        for(unsigned i=0;i<257;++i)raw(i);
#endif
#ifdef N8_PROOF_BYTE_CAP
        emit_("unitRawData",{{"padding",std::string(512*1024+1,'x')}});
#endif
    }
    void record(const PJ&){throw std::runtime_error("PROTOCOL_ERROR");}
    void stop(){if(p_->stopped)return;p_->stopped=true;p_->epoch=PC::now();p_->mark("stop");}
    void heartbeat(){}
    void preparationFailed(const std::string& code,const std::string&){p_->mark(code.c_str());stop();}
    void acknowledged(const std::string& op,const PJ&,const std::string&) {
        if(op=="unitRawData"){++p_->acked;p_->mark("individual_ack",p_->acked);}
        if(op=="unitNativeClosed")p_->mark("terminal_raw_ack");
    }
    void advancePreparation() {
        for(unsigned i=0;i<6;++i)if(tasks_[i].active() && tasks_[i].done()) {
            tasks_[i].finish();++p_->published;p_->mark("native_join",i);
        }
    }
    void poll() {
        if(!p_->stopped || p_->nativeClosed)return;
        if(next_<6) {
            const auto i=next_++;p_->mark("control_poll",i);managers_[i]=frida_device_manager_new();
            ++p_->started;p_->mark("native_start",i);
            tasks_[i].launch([this,i] {
                GError* error=nullptr;
                boundedCall(2000,[&](GCancellable* c){frida_device_manager_close_sync(managers_[i],c,&error);return 0;}
                    N7_PROGRESS_CONTEXT("owned-no-target","manager_call"));
                p_->mark(error?"native_error":"native_return",i);g_clear_error(&error);
            });
            for(unsigned n=0;n<20;++n)raw(i*20+n);
        }
        if(p_->published==6) {
            close();emit_("unitNativeClosed",{{"kind","OWN_NATIVE_CLOSE_NOT_NORMALIZED"}});
        }
    }
    void pumpProgress(std::size_t frames,std::size_t records,std::size_t bytes) {
        p_->maxFrames=(std::max)(p_->maxFrames,static_cast<unsigned>(frames));
        p_->maxRecords=(std::max)(p_->maxRecords,static_cast<unsigned>(frames+records));p_->maxBytes=(std::max)(p_->maxBytes,bytes);
        if(frames>2 || frames+records>256 || bytes>512*1024)throw std::runtime_error("cap bypass");
    }
private:
    Emit emit_;std::shared_ptr<N8Proof> p_;LocalBackend backend_;
    std::array<OwnedPreparationTask,6> tasks_;std::array<FridaDeviceManager*,6> managers_{};unsigned next_=0;
    void raw(unsigned i){emit_("unitRawData",{{"kind","RAW_NOT_NORMALIZED"},{"index",i}});++p_->emitted;}
    void close() {
        if(p_->nativeClosed)return;
        for(auto*& m:managers_)if(m){g_object_unref(m);m=nullptr;}
        p_->mark("shared_close_start");const auto done=backend_.close();p_->mark(done?"shared_close_done":"shared_close_unconfirmed");
        p_->nativeClosed=true;
    }
};
#define main unused_product_entry
#ifdef N8_PROOF_OLD
#include "trace_worker_old.h"
#else
#include "../src/trace_worker.cpp"
#endif
#undef main
int main(int argc,char** argv) {
    if(argc!=5)return 2;
    BOOL inJob=FALSE;if(!IsProcessInJob(GetCurrentProcess(),nullptr,&inJob) || !inJob)return 2;
    proof=std::make_shared<N8Proof>();std::string error;int code=0;
    InternalProgress::setSink([](const InternalProgressRecord& r){
        if(r.stage=="deinit" && r.action=="done")proof->mark("deinit_done");
        if(r.action=="cancel_begin")proof->mark("cancel_fired");
    });
    try{code=bringup<N8RawWorkload>(parseHandle(argv[1]),parseHandle(argv[2]),argv[3],argv[4]);}
    catch(const std::exception& e){error=e.what();code=error.starts_with("PROTOCOL_ERROR")?6:error.starts_with("TRACE_BUDGET_EXCEEDED")?5:4;}
    const auto truncated=InternalProgress::truncated(),sinkFailed=InternalProgress::sinkFailures()!=0;InternalProgress::setSink({});
    wchar_t path[32768];const auto n=GetModuleFileNameW(nullptr,path,32768);if(!n || n==32768)return 3;
    std::ofstream f(std::filesystem::path(std::wstring(path,n)).parent_path()/(std::string("n8-proof-")+argv[4]+".json"));
    f<<PJ{{"kind","NO_TARGET_ACTUAL_PUMP"},{"targetAttach","NOT_RUN"},{"error",error},{"exitCode",code},
        {"emitted",proof->emitted},{"acked",proof->acked},{"started",proof->started},{"published",proof->published},
        {"nativeClosed",proof->nativeClosed},{"maxFrames",proof->maxFrames},{"maxRecords",proof->maxRecords},{"maxBytes",proof->maxBytes},
        {"sinkTruncated",truncated},{"sinkFailed",sinkFailed},{"timeline",proof->timeline}}.dump(2)<<'\n';
    return f && !truncated && !sinkFailed?code:3;
}
