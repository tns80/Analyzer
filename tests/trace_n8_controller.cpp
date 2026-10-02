// BUILD_TESTING-only N8 controller; no product option or native agent changes.
#include "trace_group_host.h"
#include <iostream>
using namespace analyzer;
using namespace analyzer::trace;
using namespace analyzer::trace::workerclient;
namespace {
constexpr const char* marker="N8_TEST_ONLY_FIXED_CONTROLLER";
class ControlInput {
    HANDLE pipe_=GetStdHandle(STD_INPUT_HANDLE);std::string buffer_;
    bool eof_=false;
public:
    std::optional<std::string> poll() {
        if(const auto newline=buffer_.find('\n');newline!=std::string::npos) {
            auto line=buffer_.substr(0,newline);buffer_.erase(0,newline+1);
            if(!line.empty() && line.back()=='\r')line.pop_back();return line;
        }
        DWORD available=0;
        if(!PeekNamedPipe(pipe_,nullptr,0,nullptr,&available,nullptr)) {
            check(GetLastError()==ERROR_BROKEN_PIPE,"owned controller pipe query");eof_=true;return {};
        }
        if(!available)return {};
        check(available<=64 && buffer_.size()+available<=64,"owned control bound");
        char bytes[64];DWORD read=0;check(ReadFile(pipe_,bytes,available,&read,nullptr) && read==available,"owned control read");
        buffer_.append(bytes,read);return poll();
    }
    std::string wait() {
        const auto deadline=Clock::now()+std::chrono::seconds(10);
        while(Clock::now()<deadline){if(auto value=poll())return *value;check(!eof_,"owned TEST_ONLY controller command missing: input closed");Sleep(1);}
        throw std::runtime_error("owned TEST_ONLY controller command missing");
    }
};
// TEST_ONLY control adapter. The shared coordinator already issued stop and
// owns its absolute deadline; run() must keep receiving/ACKing pending closure.
template<class Wait,class Record,class Run>
void drivePrepared(Lifecycle phase,bool closed,Wait wait,Record record,Run run) {
    if(closed || phase==Lifecycle::closed)return;
    if(phase==Lifecycle::stopping){run();return;}
    check(wait()=="record","fixed record control");record();run();
}
bool known(const std::wstring& name) {
    return name==L"cancel-preparing" || name==L"cancel-recording" || name==L"small-max-events" || name==L"backend-missing";
}
int selfTest() {
    check(known(L"cancel-preparing") && known(L"cancel-recording") && known(L"small-max-events") && known(L"backend-missing"),"fixed cases");
    check(!known(L"arbitrary-profile") && !known(L"address"),"unknown controller case");
    TraceHostDeadlines clocks;const Clock::time_point epoch{};
    clocks.barrierEstablished(epoch);clocks.stopRequested(epoch+std::chrono::seconds(1));
    clocks.stopRequested(epoch+std::chrono::seconds(2));
    check(*clocks.cleanupDeadline==epoch+std::chrono::seconds(4),"immutable stop+3s");
    Limits limits;limits.maxEvents=4;check(limits.maxEvents==4,"fixed small max-events case");
    HANDLE input=nullptr,output=nullptr;const auto original=GetStdHandle(STD_INPUT_HANDLE);
    check(CreatePipe(&input,&output,nullptr,0),"owned parser test pipe");
    try {
        check(SetStdHandle(STD_INPUT_HANDLE,input),"owned parser test stdin");ControlInput control;
        const auto write=[&](const std::string& bytes){DWORD n=0;check(WriteFile(output,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr) && n==bytes.size(),"owned parser test write");};
        write("can");check(!control.poll(),"partial command must wait");write("cel\r\n");check(control.poll()=="cancel","split real-pipe command");
        write("prepare\nrecord\n");check(control.poll()=="prepare" && control.poll()=="record","ordered real-pipe controls");
        write(std::string(65,'x'));bool rejected=false;try{control.poll();}catch(const std::exception&){rejected=true;}check(rejected,"bounded real-pipe control");
    }catch(...){SetStdHandle(STD_INPUT_HANDLE,original);CloseHandle(input);CloseHandle(output);throw;}
    SetStdHandle(STD_INPUT_HANDLE,original);CloseHandle(input);CloseHandle(output);
    unsigned waits=0,records=0,runs=0;
    auto wait=[&]{++waits;throw std::runtime_error("old required record absent");return std::string();};
    auto record=[&]{++records;};auto run=[&]{++runs;};
    bool oldFailed=false;try{check(wait()=="record","fixed record control");record();run();}catch(const std::exception&){oldFailed=true;}
    check(oldFailed && records==0 && runs==0,"old stopping path must fail without record");
    waits=0;drivePrepared(Lifecycle::stopping,false,wait,record,run);
    check(waits==0 && records==0 && runs==1,"stopping prepared drains without waiting/record");
    drivePrepared(Lifecycle::closed,true,wait,record,run);
    check(waits==0 && records==0 && runs==1,"closed/no-prepared path cannot revive");
    unsigned normalWaits=0,normalRecords=0,normalRuns=0;
    drivePrepared(Lifecycle::attaching,false,[&]{++normalWaits;return std::string("record");},[&]{++normalRecords;},[&]{++normalRuns;});
    check(normalWaits==1 && normalRecords==1 && normalRuns==1,"normal/child-only settlement keeps record protocol");
    SessionRequest request;request.sessionId="trace:12345678-1234-1234-1234-123456789abc";request.nonce=std::string(32,'a');
    request.targets={{"p:42:123",42,"123","C:\\fixture.exe",Architecture::x64,"r:"+std::string(64,'b')}};request.rootProcessId=request.targets[0].processId;
    SessionModel model(request,request.targets,{});model.requestStop(StopReason::parent_exit);
    model.finish(CleanupStatus::unconfirmed);
    check(model.lifecycle()==Lifecycle::closed && model.status()==SessionStatus::failed && model.excluded().at(0).reasonCode==FailureCode::process_exited,"unconfirmed terminal retains root PROCESS_EXITED");
    check(model.events().empty() && model.bindings().empty(),"no fabricated facts for stopping proof");
    HANDLE missingInput=nullptr,missingOutput=nullptr;check(CreatePipe(&missingInput,&missingOutput,nullptr,0),"missing control proof pipe");
    bool missing=false;
    try {
        check(SetStdHandle(STD_INPUT_HANDLE,missingInput),"missing control stdin");ControlInput missingControl;
        CloseHandle(missingOutput);missingOutput=nullptr;
        try{drivePrepared(Lifecycle::attaching,false,[&]{return missingControl.wait();},record,run);}catch(const std::exception& e){missing=std::string(e.what()).find("command missing: input closed")!=std::string::npos;}
        const auto beforeRuns=runs,beforeRecords=records;
        drivePrepared(Lifecycle::stopping,false,[&]{return missingControl.wait();},record,run);
        check(missing && runs==beforeRuns+1 && records==beforeRecords,"same actual closed control pipe: old wait FAIL/new stopping drain PASS");
    }catch(...){SetStdHandle(STD_INPUT_HANDLE,original);CloseHandle(missingInput);if(missingOutput)CloseHandle(missingOutput);throw;}
    SetStdHandle(STD_INPUT_HANDLE,original);CloseHandle(missingInput);if(missingOutput)CloseHandle(missingOutput);
    check(missing,"required normal command missing must report directly");
    std::cout<<Json{{"status","PASS"},{"kind",marker},{"targetAttach","NOT_RUN"},{"limitsUnchanged",true},
        {"preparationHandshake",{{"oldStopping","FAIL_EXPECTED"},{"newStopping","PASS"},{"noRecordAfterStop",true},{"closedNonRevival",true},{"unconfirmedTerminal",true},{"rootReasonPreserved",true},{"requiredCommandFailure",true},{"normalRecordProtocolUnchanged",true}}}}.dump()<<std::endl;return 0;
}
}
int wmain(int argc,wchar_t** argv) {
    try {if(argc==2 && std::wstring(argv[1])==L"--self-test")return selfTest();}catch(const std::exception& e){std::cerr<<e.what()<<std::endl;return 1;}
    if(argc!=6 || !known(argv[5]))return 2;
    const auto mode=std::wstring(argv[5]);const std::filesystem::path evidence=argv[4];
    std::filesystem::create_directories(evidence);
    Json record{{"kind",marker},{"driverStatus","FAIL"},{"case",utf8(mode)}};
    ControlInput controls;bool cancelled=false; // Outlive group and failed cleanup callbacks.
    std::unique_ptr<TraceGroupHost> group;
    try {
        ObserveOptions options;options.pid=static_cast<DWORD>(std::stoul(argv[1]));
        IdentityLeases leases;const auto observed=observeWithLeases(options,leases);save(evidence/"observer.json",observed.report);
        const auto scope=std::wstring(argv[2])==L"root"?Scope::root:Scope::existing_tree;
        check(std::wstring(argv[2])==L"root" || std::wstring(argv[2])==L"existing-tree","fixed scope");
        const auto frozen=freezeTraceSelection(observed,leases,scope);
        const auto name=std::filesystem::path(wide(frozen.candidates.at(0).path)).filename();
        check(name==L"trace_fixture.exe" || name==L"trace_timezone_fixture.exe" || name==L"trace_tree_fixture.exe" || name==L"trace_tree_child.exe","owned fixture required");
        save(evidence/"freeze.json",Json{{"candidateCount",frozen.candidates.size()},{"observerCycle",frozen.observerCycle},{"scope",utf8(argv[2])}});
        std::cout<<Json{{"kind","frozen"},{"candidateCount",frozen.candidates.size()}}.dump()<<std::endl;
        check(controls.wait()=="prepare","fixed prepare control");
        const auto worker=mode==L"backend-missing"?(evidence/L"absent-owned-fixed-worker.exe").wstring():std::wstring(argv[3]);
        if(mode==L"backend-missing")check(!std::filesystem::exists(worker),"missing backend oracle precondition");
        Limits limits;if(mode==L"small-max-events")limits.maxEvents=4;
        group=std::make_unique<TraceGroupHost>(frozen,scope,worker,evidence,limits);
        group->hooks.milestone=[&](const char* kind,const Json& body){auto row=body;row["kind"]=kind;std::cout<<row.dump()<<std::endl;};
        group->hooks.stopRequested=[&] {
            if(auto value=controls.poll()){check(*value=="cancel" && mode==L"cancel-recording","fixed cancel control");cancelled=true;}
            return cancelled;
        };
        group->hooks.afterAttemptBeforeAck=[&](const TargetIdentity& target) {
            if(mode==L"cancel-preparing" && !cancelled) {
                std::cout<<Json{{"kind","attempted"},{"pid",target.pid}}.dump()<<std::endl;
                check(controls.wait()=="cancel","fixed preparing cancellation");
                cancelled=true;group->stop(StopReason::cancelled);
            }
        };
        group->prepare();
        if(!group->closed()) {
            std::cout<<Json{{"kind","prepared"},{"workerPid",group->workerPid()}}.dump()<<std::endl;
            drivePrepared(group->model().lifecycle(),group->closed(),[&]{return controls.wait();},[&]{group->record();},[&]{group->run();});
        }
        record=group->result();record["kind"]=marker;record["case"]=utf8(mode);
        save(evidence/"result.json",record);std::cout<<Json{{"kind","detached"}}.dump()<<std::endl;return 0;
    }catch(const std::exception& error) {
        if(group)try{record=group->failureResult(error.what());}catch(const std::exception& nested){record["snapshotError"]=nested.what();}
        record["kind"]=marker;record["case"]=utf8(mode);record["error"]=error.what();
        save(evidence/"result.json",record);std::cerr<<error.what()<<std::endl;
        std::cout<<Json{{"kind","terminal"}}.dump()<<std::endl;return 1;
    }
}
