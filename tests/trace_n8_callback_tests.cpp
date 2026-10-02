// Fixed TEST_ONLY source-access unit. The builder exposes only the existing
// private callback in a hashed generated header; production remains unchanged.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <frida-core.h>
#include <nlohmann/json.hpp>
#include "trace_worker_bringup_test_access.h"
#include <iostream>
using namespace analyzer::worker;
static void require(bool value,const char* text){if(!value)throw std::runtime_error(text);}
int main() {
    try {
        auto backend=std::make_shared<LocalBackend>();std::string detail;
        require(backend->open(detail),"own pinned backend open failed");
        auto* cancellation=g_cancellable_new();std::atomic<unsigned> cause=0;
        const auto begin=std::chrono::steady_clock::now();
        boundedCallWithCancel(2000,cancellation,[&](GCancellable* c){while(!g_cancellable_is_cancelled(c))Sleep(1);return 0;},[&]{freezePreparationCancellation(cause,1);});
        const auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-begin).count();
        freezePreparationCancellation(cause,2);
        require(elapsed>=2000 && elapsed<3000 && cause.load()==1 && g_cancellable_is_cancelled(cancellation),"exact2s/first cause proof failed");
        g_object_unref(cancellation);
        std::cout<<"TEST_SEAM exact attempt cancellation ms="<<elapsed<<"; target native stall root NOT_PROVED\n";
        std::deque<std::pair<std::string,Json>> notices;
        auto budget=std::make_shared<NoticeBudget>();
        {
            BringupEngine engine(std::string(32,'a'),[&](const char* op,Json body){notices.emplace_back(op,std::move(body));},backend,budget);
            engine.prepare({{"phase","prepare"},{"profile","tz-core-1"},{"target",{{"processId","unit:callback"},{"pid",1u},
                {"creationTimeTicks","42"},{"path","C:\\unit-only.exe"},{"runtimeArchitecture","x64"},{"processEvidenceId","r:unit"}}}});
            require(notices.size()==1 && notices.front().first=="attachAttemptStarted","actual attempt control missing");
            notices.clear(); // No ACK: engine can never enter a native target attach.
            const char* raw=R"({"type":"error","description":"PRIVATE_ERROR_SECRET","stack":"PRIVATE_STACK_SECRET"})";
            BringupEngine::message(nullptr,raw,nullptr,&engine);
            require(engine.messages_.size()==1 && engine.queuedBytes_==strlen(raw),"actual callback bounded reservation missing");
            engine.poll();
            require(notices.size()==1 && notices.front().first=="error","actual raw error not classified");
            require(notices.front().second.at("code")=="SCRIPT_ERROR" && notices.front().second.at("stage")=="hook","script error reason lost");
            require(notices.front().second.dump().find("PRIVATE_")==std::string::npos,"Frida description/stack leaked");
            const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
            while(!engine.closed()){require(std::chrono::steady_clock::now()<deadline,"actual callback cleanup deadline");engine.advancePreparation();Sleep(1);}
            require(engine.queuedBytes_==0 && engine.messages_.empty(),"callback storage reservation leaked");
            require(notices.size()==2 && notices.back().first=="sessionStopped" && notices.back().second.at("cleanupStatus")=="complete","actual cleanup terminal missing");
            engine.acknowledged("attachAttemptStarted",Json::object());require(engine.closed(),"late ACK revived failed engine");
            require(engine.session_==nullptr && engine.script_==nullptr && !engine.authorized_,"unexpected target resources/authorization");
        }
        require(budget->reserve(512*1024),"callback budget reservation not released");budget->release(1,512*1024);
        require(backend->close(),"actual shared native close/deinit failed");
        std::cout<<"TEST_SEAM raw Frida callback -> actual queue/poll SCRIPT_ERROR -> owned cleanup/terminal, no secrets, no native target attach PASS\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
