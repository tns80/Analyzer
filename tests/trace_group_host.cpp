// BUILD_TESTING-only fixed owned-tree driver. The shared coordinator is product code.
#include "trace_group_host.h"
#include <atomic>
#include <iostream>
using namespace analyzer;
using namespace analyzer::trace;
using namespace analyzer::trace::workerclient;
int wmain(int argc,wchar_t** argv) {
    if(argc!=6)return 2;
    const std::filesystem::path evidence=argv[4];std::filesystem::create_directories(evidence);
    const bool diagnostic=std::wstring(argv[5])==L"diagnostic";
    const char* evidenceKind=diagnostic?"INTERNAL_DIAGNOSTIC_NOT_ACCEPTANCE":"REAL_OS_OWNED_TREE";
    Json record{{"driverStatus","FAIL"},{"kind",evidenceKind}};
    Json acceptedAttempts=Json::array();
    std::unique_ptr<TraceGroupHost> ownedGroup;
    try {
        const auto scope=std::wstring(argv[2])==L"root"?Scope::root:Scope::existing_tree;
        check(std::wstring(argv[2])==L"root" || std::wstring(argv[2])==L"existing-tree","fixed scope required");
        ObserveOptions options;options.pid=static_cast<DWORD>(std::stoul(argv[1]));
        IdentityLeases leases;const auto observation=observeWithLeases(options,leases);save(evidence/"observer.json",observation.report);
        const auto frozen=freezeTraceSelection(observation,leases,scope);
        const auto name=std::filesystem::path(wide(frozen.candidates.at(0).path)).filename();
        check(name==L"trace_tree_fixture.exe" || name==L"trace_tree_child.exe","owned fixture required");
        Json description{{"kind","frozen"},{"observerCycle",frozen.observerCycle},{"frozenAt",frozen.frozenAt},{"scope",utf8(argv[2])},{"candidateCount",frozen.candidates.size()}};
        save(evidence/"freeze.json",description);std::cout<<description.dump()<<std::endl;
        std::string command;check(bool(std::getline(std::cin,command)) && command=="prepare","owned preparation control");
        ownedGroup=std::make_unique<TraceGroupHost>(frozen,scope,argv[3],evidence);auto& group=*ownedGroup;
        group.hooks.milestone=[&](const char* kind,const Json& body){auto value=body;value["kind"]=kind;std::cout<<value.dump()<<std::endl;};
        group.hooks.afterAttemptBeforeAck=[&](const TargetIdentity& target) {
            acceptedAttempts.push_back(target.processId);
            if(std::wstring(argv[5])==L"attempt-exit" && target.processId==frozen.attemptQueue.at(1).processId) {
                std::cout<<Json{{"kind","attempted"},{"pid",target.pid}}.dump()<<std::endl;
                check(bool(std::getline(std::cin,command)) && command=="continue","owned attempt control");
            }
        };
        group.prepare();
        if(!group.closed()) {
            std::cout<<Json{{"kind","prepared"},{"workerPid",group.workerPid()}}.dump()<<std::endl;
            check(bool(std::getline(std::cin,command)) && command=="record","owned record control");
            group.record();group.run();
        }
        record=group.result();record["kind"]=evidenceKind;
        if(diagnostic){record["driverStatus"]="NOT_RUN";record["acceptanceStatus"]="NOT_RUN";record["diagnosticDriverOutcome"]="completed";}
        // Snapshot facts are preserved independently; no trace facts added to this old report.
        std::ifstream savedObservation(evidence/"observer.json");
        check(observation.report==Json::parse(savedObservation),"Observer facts mutated");
        record["acceptedAttemptLedger"]=acceptedAttempts;
        save(evidence/"result.json",record);std::cout<<Json{{"kind","detached"},{"driverStatus",diagnostic?"NOT_RUN":"PASS"}}.dump()<<std::endl;return 0;
    }catch(const std::exception& e){
        if(ownedGroup)try{record=ownedGroup->failureResult(e.what());record["kind"]=evidenceKind;}catch(const std::exception& snapshot){record["snapshotError"]=snapshot.what();}
        if(diagnostic){record["acceptanceStatus"]="NOT_RUN";record["diagnosticDriverOutcome"]="failed";}
        record["acceptedAttemptLedger"]=acceptedAttempts;
        record["error"]=e.what();save(evidence/"result.json",record);
        std::cout<<Json{{"kind","terminal"},{"snapshotIsFinal",record.value("snapshotIsFinal",false)}}.dump()<<std::endl;
        std::cerr<<e.what()<<std::endl;return 1;}
}
