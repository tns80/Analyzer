#include "trace_worker_client.h"
#include <iostream>
using namespace analyzer::trace::workerclient;
using analyzer::Json;
int wmain(int argc,wchar_t** argv) {
    if(argc!=3)return 2;const std::filesystem::path binary=argv[1],out=argv[2];
    std::filesystem::create_directories(out);
    Json result{{"kind","TEST_SEAM_ACTUAL_PRIVATE_PIPE_10S"},{"targetAttach","NOT_RUN"},{"status","FAIL"}};
    try {
        Worker w(binary.wstring(),"n8-10s-proof",randomHex(),out);
        BOOL inJob=FALSE;check(IsProcessInJob(w.process.h,w.job.h,&inJob) && inJob,"exact owned Job");result["jobVerified"]=true;
        w.send("describe");check(w.receive(2000).at("opcode")=="describe","describe");w.ack();
        auto last=Clock::now();unsigned leases=0;
        w.idle=[&]{if(Clock::now()-last>=std::chrono::milliseconds(400)){w.send("start",{{"phase","lease"}});last=Clock::now();++leases;}};
        const auto begun=Clock::now();w.send("start",{{"phase","prepare"}});
        auto frame=w.receive(11000);
        check(frame.at("opcode")=="unitTimeoutObserved" && frame.at("body").at("kind")=="RAW_TIMEOUT_NOT_NORMALIZED" && frame.at("body").at("reason")=="TRACE_TIMEOUT","actual preparing timeout");
        w.deadlines.stopRequested(Clock::now());w.ack();
        frame=w.receive(3000);check(frame.at("opcode")=="unitNativeClosed","actual close terminal");w.ack();
        const auto remain=std::chrono::duration_cast<std::chrono::milliseconds>(*w.deadlines.cleanupDeadline-Clock::now()).count();
        check(remain>0 && WaitForSingleObject(w.process.h,static_cast<DWORD>(remain))==WAIT_OBJECT_0,"worker did not close inside fixed3s");
        result["exit"]=w.exitObservation();check(result["exit"]["exitCode"]==0,"worker exit nonzero");
        std::ifstream f(binary.parent_path()/("budget-proof-"+w.nonce+".json"));check(bool(f),"proof file");result["probe"]=Json::parse(f);
        const auto& p=result["probe"];check(p["actualReason"]=="TRACE_TIMEOUT" && p["watchdogMs"].get<long long>()>=9900 && p["watchdogMs"].get<long long>()<10500,"unchanged actual10s watchdog");
        check(p["sharedCloseComplete"]==true && p["cleanupMs"].get<long long>()<3000,"native shared close/deinit");
        check(p["acceptedACKs"]==Json::array({"describe","unitTimeoutObserved","unitNativeClosed"}),"individual ordered ACKs");
        result["leases"]=leases;result["elapsedMs"]=std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-begun).count();result["status"]="PASS";
        save(out/"result.json",result);return 0;
    }catch(const std::exception& e){result["error"]=e.what();save(out/"result.json",result);std::cerr<<e.what()<<'\n';return 1;}
}
