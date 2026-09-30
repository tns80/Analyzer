// Test-build-only selection/exit driver. No backend, hook, launcher or report migration.
#include "trace_identity.h"
#include <fstream>
#include <iostream>
using namespace analyzer;
using namespace analyzer::trace;
int wmain(int argc,wchar_t** argv) {
    if(argc!=6)return 2;
    Json record{{"kind","REAL_OS_OBSERVER_IDENTITY"},{"status","FAIL"},{"attach","NOT_RUN"}};
    try {
        ObserveOptions options;
        options.pid=static_cast<DWORD>(std::stoul(argv[1]));
        const std::wstring mode=argv[2];
        if(mode==L"exe")options.exe=argv[3];
        else if(mode==L"baseline")options.baseline=argv[3];
        else if(mode!=L"pid" && mode!=L"exit")return 2;
        IdentityLeases leases;auto observed=observeWithLeases(options,leases);
        record["observer"]=observed.report;record["observerExit"]=observed.exitCode;
        if(observed.exitCode) {record["status"]="REJECTED";}
        else {
            const auto selected=currentTraceRoot(observed,leases);
            const auto target=traceTargetFromObservation(observed.report,selected);
            record["target"]={{"processId",target.processId},{"pid",target.pid},{"path",target.path},
                {"creationTimeTicks",target.creationTimeTicks},{"processEvidenceId",target.processEvidenceId},{"cycle",selected.cycle}};
            if(mode==L"exit") {
                if(WaitForSingleObject(selected.identity->handle.h,10000)!=WAIT_OBJECT_0)throw std::runtime_error("fixture did not exit naturally");
                try {verifyIdentityLease(*selected.identity);throw std::runtime_error("exited lease accepted");}
                catch(const Error& e) {if(e.code!="PROCESS_EXITED")throw;record["exitRejection"]=e.code;}
            }
            record["status"]="PASS";
        }
    }catch(const Error& e) {record["error"]=e.code;record["message"]=e.what();}
     catch(const std::exception& e) {record["error"]=e.what();}
    std::ofstream output(argv[4],std::ios::binary);output<<record.dump(2)<<'\n';
    std::cout<<record.at("status")<<std::endl;
    const bool expectedRejected=std::wstring(argv[5])==L"reject";
    return output && record["status"]==(expectedRejected?"REJECTED":"PASS")?0:1;
}
