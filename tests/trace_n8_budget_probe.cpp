// No target. Exact production pump watchdog, private pipes and individual ACKs;
// test workload emits raw progress only after actual owned backend close/deinit.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <frida-core.h>
#include <nlohmann/json.hpp>
#include "trace_worker_group.h"
#include <filesystem>
#include <fstream>
using namespace analyzer::worker;
using BC=std::chrono::steady_clock;
static Json proof{{"kind","N8_NO_TARGET_EXACT_10S_WATCHDOG"},{"targetAttach","NOT_RUN"}};
static BC::time_point epoch;
class N8BudgetWorkload {
public:
    N8BudgetWorkload(std::string,BringupEngine::Emit emit):emit_(std::move(emit)){}
    bool closed()const{return closed_;}
    void prepare(const Json& b){if(b!=Json{{"phase","prepare"}})throw std::runtime_error("PROTOCOL_ERROR");epoch=BC::now();std::string detail;if(!backend_.open(detail))throw std::runtime_error(detail);}
    void record(const Json&){throw std::runtime_error("PROTOCOL_ERROR");}
    void stop(){throw std::runtime_error("unexpected external stop; no10s proof");}
    void heartbeat(){++heartbeats_;}
    void advancePreparation(){}
    void poll(){}
    void preparationFailed(const std::string& code,const std::string&) {
        if(!cause_.empty())throw std::runtime_error("cause refreshed");cause_=code;
        proof["watchdogMs"]=std::chrono::duration_cast<std::chrono::milliseconds>(BC::now()-epoch).count();
        proof["actualReason"]=code;proof["heartbeats"]=heartbeats_;
        emit_("unitTimeoutObserved",{{"kind","RAW_TIMEOUT_NOT_NORMALIZED"},{"reason",code}});
        const auto stop=BC::now();proof["sharedCloseComplete"]=backend_.close();closed_=true;
        proof["cleanupMs"]=std::chrono::duration_cast<std::chrono::milliseconds>(BC::now()-stop).count();
        emit_("unitNativeClosed",{{"kind","OWN_NATIVE_CLOSE_NOT_NORMALIZED"}});
    }
    void acknowledged(const std::string& opcode,const Json&,const std::string&){proof["acceptedACKs"].push_back(opcode);}
private:
    BringupEngine::Emit emit_;LocalBackend backend_;bool closed_=false;unsigned heartbeats_=0;std::string cause_;
};
#define main unused_product_main
#include "../src/trace_worker.cpp"
#undef main
int main(int argc,char** argv) {
    if(argc!=5)return 2;BOOL inJob=FALSE;if(!IsProcessInJob(GetCurrentProcess(),nullptr,&inJob) || !inJob)return 2;
    int code=0;try{code=bringup<N8BudgetWorkload>(parseHandle(argv[1]),parseHandle(argv[2]),argv[3],argv[4]);}
    catch(const std::exception& e){proof["error"]=e.what();code=4;}
    proof["exitCode"]=code;
    wchar_t path[32768];const auto n=GetModuleFileNameW(nullptr,path,32768);if(!n || n==32768)return 3;
    std::ofstream f(std::filesystem::path(std::wstring(path,n)).parent_path()/("budget-proof-"+std::string(argv[4])+".json"));
    f<<proof.dump(2)<<'\n';return f?code:3;
}
