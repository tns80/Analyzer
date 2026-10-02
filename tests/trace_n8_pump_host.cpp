// Actual Worker/Job/pipe/codec/individual ACKs. No target nor normalized notice.
#include "trace_worker_client.h"
#include <iostream>
using namespace analyzer::trace::workerclient;
using analyzer::Json;
int wmain(int argc,wchar_t** argv) {
    if(argc!=4)return 2;
    const std::filesystem::path binary=argv[1],out=argv[2];const std::wstring mode=argv[3];
    std::filesystem::create_directories(out);
    Json r{{"kind","NO_TARGET_ACTUAL_PRIVATE_PIPE"},{"targetAttach","NOT_RUN"},{"mode",analyzer::utf8(mode)},
        {"absoluteCleanupMs",3000},{"individualACKs",0},{"terminalRawACK",false}};
    try {
        Worker w(binary.wstring(),"n8-private-pump-proof",randomHex(),out);r["nonce"]=w.nonce;
        BOOL inJob=FALSE;check(IsProcessInJob(w.process.h,w.job.h,&inJob) && inJob,"exact owned Job");r["jobVerified"]=true;
        w.send("describe");check(w.receive(2000).at("opcode")=="describe","describe");w.ack();
        w.send("start",{{"phase","prepare"}});
        const bool caps=mode==L"caps";
        if(!caps){w.deadlines.stopRequested(Clock::now());w.send("stop");}
        unsigned received=0,acks=0;const auto epoch=Clock::now();bool terminal=false;std::string error;
        try {
            for(;;) {
                const auto f=w.receive(10000);const auto op=f.at("opcode").get<std::string>();
                if(op=="unitNativeClosed") {
                    check(received==120 && f.at("body").at("kind")=="OWN_NATIVE_CLOSE_NOT_NORMALIZED","terminal order");
                    w.ack();terminal=true;r["terminalRawACK"]=true;break;
                }
                check(op=="unitRawData" && f.at("body").at("kind")=="RAW_NOT_NORMALIZED" && f.at("body").at("index")==received,"raw order/no replay");
                ++received;
                if(mode==L"latency")std::this_thread::sleep_for(std::chrono::milliseconds(12));
                if(mode==L"expired")std::this_thread::sleep_for(std::chrono::milliseconds(40));
                check(!w.deadlines.cleanupDue(Clock::now()),"CLEANUP_UNCONFIRMED: absolute stop+3s deadline expired");
                if(received==1 && mode==L"gap-ack")w.send("ack",{{"sequence",w.incoming+1}});
                else if(received==1 && mode==L"backward-ack")w.send("ack",{{"sequence",w.incoming-1}});
                else {w.ack();++acks;if(received==1 && mode==L"duplicate-ack")w.ack();}
            }
        }catch(const std::exception& e){error=e.what();}
        const auto remaining=w.deadlines.cleanupDeadline?std::chrono::duration_cast<std::chrono::milliseconds>(*w.deadlines.cleanupDeadline-Clock::now()).count():0;
        const bool exitedBefore=terminal && remaining>0 && WaitForSingleObject(w.process.h,static_cast<DWORD>(remaining))==WAIT_OBJECT_0;
        r["workerExitBefore3s"]=exitedBefore;r["elapsedMs"]=std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-epoch).count();
        if(!exitedBefore){w.output=analyzer::Handle();check(WaitForSingleObject(w.process.h,5000)==WAIT_OBJECT_0,"own worker failed to settle after observation");}
        r["postFailureObservationMs"]=exitedBefore?0:5000;r["exit"]=w.exitObservation();r["received"]=received;r["individualACKs"]=acks;r["transportError"]=error;
        std::ifstream f(binary.parent_path()/("n8-proof-"+w.nonce+".json"));check(bool(f),"actual worker evidence");r["probe"]=Json::parse(f);
        const auto& p=r.at("probe");
        const bool invalid=mode==L"gap-ack" || mode==L"backward-ack" || mode==L"duplicate-ack";
        check(invalid?p.at("acked").get<unsigned>()<=acks:p.at("acked")==acks,"actual individually accepted ACK ledger");
        r["completeCleanupProof"]=(received==120 && acks==120 && terminal && exitedBefore && p.at("exitCode")==0 && p.at("published")==6 && p.at("nativeClosed")==true)?"PASS":"FAIL";
        r["driverStatus"]="PASS";save(out/"result.json",r);return 0;
    }catch(const std::exception& e){r["driverStatus"]="FAIL";r["error"]=e.what();save(out/"result.json",r);std::cerr<<e.what()<<'\n';return 1;}
}
