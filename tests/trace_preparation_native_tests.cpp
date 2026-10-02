// Explicit unit-level TEST_SEAM. Skip ACKs prevent ALL native target attach.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <frida-core.h>
#include <nlohmann/json.hpp>
#include "trace_worker_group.h"
#include <iostream>
#include <sstream>
using namespace analyzer::worker;
static void require(bool ok,const char* message){if(!ok)throw std::runtime_error(message);}
static Json input(unsigned count=16) {
    Json targets=Json::array();for(unsigned i=0;i<count;++i)targets.push_back({{"processId","test:"+std::to_string(i)},
        {"pid",std::uint32_t(i+1)},{"creationTimeTicks","42"},{"path","C:\\unit-only.exe"},
        {"runtimeArchitecture","x64"},{"processEvidenceId","r:unit"}});
    return {{"phase","prepare"},{"profile","tz-core-1"},{"targets",targets}};
}
struct OwnContextBlock {std::atomic<bool> entered=false,release=false,exited=false;};
static gboolean blockOwnContext(gpointer data) {
    auto block=*static_cast<std::shared_ptr<OwnContextBlock>*>(data);block->entered.store(true);
    while(!block->release.load())Sleep(1);
    block->exited.store(true);return FALSE;
}
static void freeContextBlock(gpointer data){delete static_cast<std::shared_ptr<OwnContextBlock>*>(data);}
int main() {
    std::cerr<<"unit main entered\n";
    try {
        std::ostringstream progress;
#ifdef ANALYZER_N7_INTERNAL_PROGRESS
        InternalProgress::setSink([&](const InternalProgressRecord& r){progress<<r.ordinal<<' '<<r.tickMs<<' '<<r.subject<<' '<<r.stage<<' '<<r.action<<'\n';});
#endif
        const auto owner=std::this_thread::get_id();std::deque<std::pair<std::string,Json>> notices;
        require(mayProgressNotices(124,384*1024),"bounded lifecycle headroom denied");
        require(!mayProgressNotices(125,384*1024) && !mayProgressNotices(124,384*1024+1),"lifecycle headroom bypass");
        NoticeBudget callbackBudget;
        for(unsigned i=0;i<256;++i)require(callbackBudget.reserve(2048),"callback cap admitted prefix missing");
        require(!callbackBudget.reserve(1),"callback cap bypass");
        callbackBudget.release(1,2048);require(callbackBudget.reserve(2048),"single-message callback credit not reusable");
        callbackBudget.release(256,512*1024);require(callbackBudget.reserve(512*1024),"callback ownership reservation leaked");
        require(!callbackBudget.reserve(1),"callback byte cap bypass");callbackBudget.release(1,512*1024);
        GroupEngine group(std::string(32,'a'),[&](const char* op,Json body){require(std::this_thread::get_id()==owner,"wire emit left owner thread");notices.emplace_back(op,std::move(body));});
        group.prepare(input());std::cerr<<"initial slots emitted\n";require(notices.size()==4,"initial preparation must reserve exactly four slots");
        unsigned attempts=0,stops=0;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
        while(!group.closed() || !notices.empty()) {
            require(std::chrono::steady_clock::now()<deadline,"skip cleanup did not settle");
            while(!notices.empty()) {
                auto [op,body]=std::move(notices.front());notices.pop_front();
                if(op=="attachAttemptStarted") {
                    require(body.at("processId")=="test:"+std::to_string(attempts++),"frozen prefix reordered/refilled");
                    group.acknowledged(op,{{"skipReason","TRACE_CANCELLED"}},body.at("processId"));
                    std::cerr<<"skipped "<<attempts<<'\n';
                } else {require(op=="sessionStopped" && body.at("cleanupStatus")=="complete","unexpected hook/ready/event or cleanup failure");++stops;}
            }
            group.advancePreparation();group.poll();std::this_thread::yield();
        }
        require(attempts==16 && stops==1,"full fixed prefix must settle with one global close");
        group.acknowledged("attachAttemptStarted",Json::object(),"test:0");require(group.closed(),"late ACK revived closed engine");
        std::deque<std::pair<std::string,Json>> cancelledNotices;
        GroupEngine cancelledGroup(std::string(32,'b'),[&](const char* op,Json body){cancelledNotices.emplace_back(op,std::move(body));});
        cancelledGroup.prepare(input(4));require(cancelledNotices.size()==4,"cancel test slots changed");cancelledGroup.stop();
        for(unsigned i=0;i<4;++i)cancelledGroup.acknowledged("attachAttemptStarted",Json::object(),"test:"+std::to_string(i));
        const auto cancelledDeadline=std::chrono::steady_clock::now()+std::chrono::seconds(1);
        while(!cancelledGroup.closed()) {
            require(std::chrono::steady_clock::now()<cancelledDeadline,"cancelled owner cleanup did not settle");
            cancelledGroup.advancePreparation();cancelledGroup.poll();std::this_thread::yield();
        }
        require(cancelledNotices.size()==5 && cancelledNotices.back().first=="sessionStopped","late control ACK revived native prepare/callback");
        std::cout<<"TEST_SEAM actual GroupEngine: prefix16, initial slots4, skip-before-attach, async cleanup, late ACK, owner-only emit PASS\n";
        // Production constructs the native cancellable only after LocalBackend
        // frida_init. Honour that same pinned initialization in this own-process test.
        frida_init();
        auto* cancelledError=g_error_new_literal(G_IO_ERROR,G_IO_ERROR_CANCELLED,"unit cancellation");
        auto* timedError=g_error_new_literal(FRIDA_ERROR,FRIDA_ERROR_TIMED_OUT,"unit native timeout");
        auto* scriptError=g_error_new_literal(FRIDA_ERROR,FRIDA_ERROR_INVALID_ARGUMENT,"unit script creation error");
        require(std::string(preparationFailureCode(cancelledError,"SCRIPT_ERROR"))=="TRACE_TIMEOUT","create/load cancellation misclassified");
        require(std::string(preparationFailureCode(cancelledError,"SCRIPT_ERROR",true))=="TRACE_CANCELLED","actual stop cancellation misclassified");
        require(std::string(preparationFailureCode(timedError,"SCRIPT_ERROR"))=="TRACE_TIMEOUT","native timeout misclassified");
        require(std::string(preparationFailureCode(scriptError,"SCRIPT_ERROR"))=="SCRIPT_ERROR","actual script failure lost");
        require(std::string(preparationFailureCode(nullptr,"BACKEND_UNAVAILABLE"))=="BACKEND_UNAVAILABLE","absent native error fabricated");
        std::atomic<unsigned> timeoutFirst=0,stopFirst=0;
        freezePreparationCancellation(timeoutFirst,1);freezePreparationCancellation(timeoutFirst,2);
        freezePreparationCancellation(stopFirst,2);freezePreparationCancellation(stopFirst,1);
        require(timeoutFirst.load()==1 && stopFirst.load()==2,"first cancellation cause refreshed");
        g_clear_error(&cancelledError);g_clear_error(&timedError);g_clear_error(&scriptError);
        std::cout<<"N8 TEST_SEAM actual pinned GError cancellation/timeout classification PASS\n";

        auto* cancel=g_cancellable_new();
        const auto started=std::chrono::steady_clock::now();
        boundedCallWithCancel(20,cancel,[](GCancellable* value){while(!g_cancellable_is_cancelled(value))std::this_thread::yield();return 0;});
        require(g_cancellable_is_cancelled(cancel),"cancellation did not reach native cancellable");g_object_unref(cancel);
        require(std::chrono::steady_clock::now()-started<std::chrono::seconds(1),"cancellation helper hung");
        // Real pinned AsyncTask/MainContext, our own runtime only, zero targets.
        // Cancel is a request; it cannot preempt an occupied context dispatcher.
        auto blocked=std::make_shared<OwnContextBlock>();auto* manager=frida_device_manager_new();
        auto* source=g_idle_source_new();g_source_set_callback(source,blockOwnContext,new std::shared_ptr<OwnContextBlock>(blocked),freeContextBlock);
        g_source_attach(source,frida_get_main_context());g_source_unref(source);
        const auto waitUntil=std::chrono::steady_clock::now()+std::chrono::seconds(1);
        while(!blocked->entered.load() && std::chrono::steady_clock::now()<waitUntil)Sleep(1);
        if(!blocked->entered.load()){blocked->release.store(true);throw std::runtime_error("own context did not enter controlled block");}
        auto* queuedCancel=g_cancellable_new();GError* queuedError=nullptr;
        OwnedPreparationTask queued;
        struct ReleaseOnFailure {std::shared_ptr<OwnContextBlock> block;~ReleaseOnFailure(){block->release.store(true);}} releaseOnFailure{blocked};
        queued.launch([&]{boundedCallWithCancel(20,queuedCancel,[&](GCancellable* c){N7_PROGRESS("unit-only","queued_manager_close","native_call_enter");frida_device_manager_close_sync(manager,c,&queuedError);N7_PROGRESS("unit-only","queued_manager_close","native_call_return");return 0;} N7_PROGRESS_CONTEXT("unit-only","queued_manager_close"));});
        while(!g_cancellable_is_cancelled(queuedCancel) && std::chrono::steady_clock::now()<waitUntil)Sleep(1);
        const bool cancelled=g_cancellable_is_cancelled(queuedCancel);
        const bool returnedWhileBlocked=queued.done();
        blocked->release.store(true);queued.finish();
        require(cancelled && !returnedWhileBlocked,"expected cancel request without native return while context occupied");
        require(blocked->exited.load(),"context callback lifetime not settled");
        require(queuedError && g_error_matches(queuedError,G_IO_ERROR,G_IO_ERROR_CANCELLED),"queued native close cancellation result lost");
        g_clear_error(&queuedError);g_object_unref(queuedCancel);g_object_unref(manager);
        // Four preparation-like callers overlap one cleanup caller on the SAME
        // own pinned context. This probes cancellation/ownership, not target attach.
        auto overlap=std::make_shared<OwnContextBlock>();auto* sharedManager=frida_device_manager_new();
        auto* blocker=g_idle_source_new();g_source_set_callback(blocker,blockOwnContext,new std::shared_ptr<OwnContextBlock>(overlap),freeContextBlock);
        g_source_attach(blocker,frida_get_main_context());g_source_unref(blocker);
        const auto overlapLimit=std::chrono::steady_clock::now()+std::chrono::seconds(1);
        while(!overlap->entered.load() && std::chrono::steady_clock::now()<overlapLimit)Sleep(1);
        if(!overlap->entered.load()){overlap->release.store(true);throw std::runtime_error("overlap block absent");}
        std::array<GCancellable*,5> cancellations{};std::array<GError*,5> errors{};
        std::array<OwnedPreparationTask,5> operations;
        ReleaseOnFailure releaseOverlap{overlap}; // release context, then join, then destroy captured arrays
        for(unsigned i=0;i<5;++i) {
            cancellations[i]=g_cancellable_new();
            operations[i].launch([&,i]{boundedCallWithCancel(20,cancellations[i],[&](GCancellable* c){frida_device_manager_close_sync(sharedManager,c,&errors[i]);return 0;} N7_PROGRESS_CONTEXT(i==4?"unit-cleanup":"unit-prepare", "context_overlap"));});
        }
        bool allCancelled=false;
        while(std::chrono::steady_clock::now()<overlapLimit) {
            allCancelled=std::all_of(cancellations.begin(),cancellations.end(),[](auto* c){return g_cancellable_is_cancelled(c);});
            if(allCancelled)break;Sleep(1);
        }
        const bool allPending=std::all_of(operations.begin(),operations.end(),[](const auto& t){return !t.done();});
        overlap->release.store(true);
        for(auto& op:operations)op.finish();
        require(allCancelled && allPending && overlap->exited.load(),"overlap cancellation/context/lifetime proof absent");
        for(unsigned i=0;i<5;++i){require(errors[i] && g_error_matches(errors[i],G_IO_ERROR,G_IO_ERROR_CANCELLED),"overlap native cancellation lost");g_clear_error(&errors[i]);g_object_unref(cancellations[i]);}
        g_object_unref(sharedManager);
        std::cout<<"TEST_SEAM four preparation-like calls plus cleanup share context: cancellation cannot preempt; refs/callback/timers joined PASS. Actual target stall NOT_REPRODUCED\n";
        N7_PROGRESS("unit-only","deinit","start");frida_deinit();N7_PROGRESS("unit-only","deinit","done");
#ifdef ANALYZER_N7_INTERNAL_PROGRESS
        require(!InternalProgress::truncated() && InternalProgress::sinkFailures()==0,"internal progress incomplete");
        InternalProgress::setSink({});
#endif
        std::cout<<progress.str()<<"TEST_SEAM pinned own context: cancel fires while sync caller cannot return until dispatch release PASS\n";
        std::cout<<"TEST_SEAM shared cancellation helper PASS; native target attach NOT_RUN\n";return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
