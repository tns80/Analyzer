// No-target driver using the SAME private Worker pipes, Job startup, frames and ACK.
#include "trace_worker_client.h"
#include <iostream>
using namespace analyzer::trace::workerclient;
using analyzer::Json;
int wmain(int argc,wchar_t** argv) {
    if(argc!=4)return 2;
    const std::filesystem::path binary=argv[1],out=argv[2];const std::wstring mode=argv[3];
    if(mode!=L"slow" && mode!=L"fast" && mode!=L"preparation" && mode!=L"bounds" && mode!=L"bad-ack" && mode!=L"duplicate-ack")return 2;
    std::filesystem::create_directories(out);
    Json report{{"kind","TEST_SEAM_NO_TARGET_RAW_PIPE"},{"targetAttach","NOT_RUN"},{"acceptance","NOT_RUN"},{"mode",analyzer::utf8(mode)}};
    try {
        Worker worker(binary.wstring(),"n7-no-target-private-pipe",randomHex(),out);
        report["nonce"]=worker.nonce;report["workerPid"]=GetProcessId(worker.process.h);
        BOOL inJob=FALSE;check(IsProcessInJob(worker.process.h,worker.job.h,&inJob) && inJob,"own exact Job");
        report["ownJobVerified"]=true;
        worker.send("describe");auto f=worker.receive(3000);check(f.at("opcode")=="describe","actual describe");worker.ack();
        worker.send("start",{{"phase","prepare"}});
        const bool cleanup=mode!=L"preparation" && mode!=L"bounds";
        if(cleanup){worker.deadlines.stopRequested(Clock::now());worker.send("stop");}
        unsigned received=0,oneFrameChecks=0;Json arrivals=Json::array();std::string outcome;
        const auto epoch=Clock::now();
        try {
            for(;;) {
                f=worker.receive(5000);check(f.at("opcode")=="unitRawData","only raw probe data permitted");
                check(f.at("body").at("kind")=="RAW_PIPE_WORKLOAD_NOT_NORMALIZED" && f.at("body").at("index")==received,"raw order/no replay");
                ++received;arrivals.push_back({{"sequence",worker.incoming},{"ms",std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-epoch).count()}});
                if(mode==L"slow" || mode==L"preparation")std::this_thread::sleep_for(std::chrono::milliseconds(32));
                if(worker.deadlines.cleanupDue(Clock::now()))throw std::runtime_error("CLEANUP_UNCONFIRMED: absolute stop+3s deadline expired");
                DWORD waiting=0;check(PeekNamedPipe(worker.input.h,nullptr,0,nullptr,&waiting,nullptr),"unit pipe observation");
                check(waiting==0,"more than one unacknowledged frame");++oneFrameChecks;
                if(mode==L"bad-ack" && received==1)worker.send("ack",{{"sequence",worker.incoming+1}});
                else {worker.ack();if(mode==L"duplicate-ack" && received==1)worker.ack();}
                if(received==120) {worker.output=analyzer::Handle();break;} // Own input EOF, no fake terminal notice.
            }
        }catch(const std::exception& e){outcome=e.what();worker.output=analyzer::Handle();}
        check(WaitForSingleObject(worker.process.h,5000)==WAIT_OBJECT_0,"no-target worker did not settle");
        report["received"]=received;report["transportOutcome"]=outcome;report["arrivals"]=arrivals;report["exit"]=worker.exitObservation();
        const auto summary=binary.parent_path()/("pipe-proof-"+worker.nonce+".json");
        std::ifstream file(summary);check(bool(file),"no-target summary");report["probe"]=Json::parse(file);
        const auto& p=report["probe"];check(p.at("acked")<=received,"ACK count");
        report["allRawFramesOrdered"]=true;report["fixedOneFrameACK"]=true;report["oneFrameACKChecks"]=oneFrameChecks;
        report["sameAbsoluteHostCleanupDeadlineApplied"]=cleanup;
        // This wait observes ONLY failed no-target worker teardown, after the
        // accepted cleanup budget. It cannot establish clean cleanup within3s.
        report["postFailureObservationNotCleanupBudgetMs"]=5000;
        report["configuredACKDelayMs"]=(mode==L"slow" || mode==L"preparation")?32:0;
        report["status"]="PASS";save(out/"result.json",report);return 0;
    }catch(const std::exception& e){report["status"]="FAIL";report["error"]=e.what();save(out/"result.json",report);std::cerr<<e.what()<<'\n';return 1;}
}
