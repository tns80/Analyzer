#include "trace_identity.h"
#include <algorithm>

namespace analyzer::trace {
namespace {
[[noreturn]] void invalid() {
    throw Error(7,"IDENTITY_UNVERIFIED","traceIdentity","No matching current Observer process fact and retained lease");
}
unsigned lastProcessCycle(const Json& report) {
    const auto& rt=report.at("runtimeObservation");
    if(rt.at("backend")!="toolhelp_snapshot" || rt.at("sessionId").is_null())invalid();
    std::optional<unsigned> last;
    for(const auto& cycle:rt.at("cycles")) {
        const auto index=cycle.at("index").get<unsigned>();
        if(std::any_of(rt.at("processes").begin(),rt.at("processes").end(),
            [&](const Json& p){return p.at("cycle")==index;}))last=index;
    }
    if(!last)invalid();
    return *last;
}
}
static TargetIdentity referenceFromObservation(const Json& report,const ObservedIdentityLease& observed) {
    try {
        if(!observed.identity || observed.cycle!=lastProcessCycle(report))invalid();
        const auto& lease=*observed.identity;
        const auto path=utf8(lease.path);
        if(path.empty() || path.size()>8192 || path.find('\0')!=std::string::npos)invalid();
        const auto& rt=report.at("runtimeObservation");
        const Json* process=nullptr;
        for(const auto& p:rt.at("processes"))if(p.at("evidenceId")==observed.processEvidenceId) {
            if(process)invalid();process=&p;
        }
        if(!process)invalid();
        const auto& p=*process;
        if(p.at("cycle")!=observed.cycle || p.at("id")!=lease.id || p.at("pid")!=lease.pid ||
           p.at("creationTimeTicks")!=std::to_string(lease.created) || p.at("path")!=path ||
           p.at("runtimeArchitecture")!=lease.arch)invalid();
        unsigned matches=0;
        for(const auto& e:report.at("evidence"))if(e.at("id")==observed.processEvidenceId) {
            ++matches;auto fact=e;fact.erase("id");auto value=p;value.erase("evidenceId");
            if(runtimeEvidenceId(fact)!=observed.processEvidenceId || e.at("source")!="runtime" ||
               e.at("kind")!="process_presence" || e.at("method")!="toolhelp_snapshot" ||
               e.at("meaning")!="snapshot_presence_only" || e.at("value")!=value ||
               e.at("observation").at("sessionId")!=rt.at("sessionId") ||
               e.at("observation").at("cycle")!=observed.cycle)invalid();
        }
        if(matches!=1)invalid();
        return {lease.id,lease.pid,std::to_string(lease.created),path,
                lease.arch=="x64"?Architecture::x64:lease.arch=="x86"?Architecture::x86:Architecture::unsupported,observed.processEvidenceId};
    } catch(const Error&) {throw;} catch(const Json::exception&) {invalid();}
}
TargetIdentity traceTargetFromObservation(const Json& report,const ObservedIdentityLease& observed) {
    const auto target=referenceFromObservation(report,observed);
    verifyIdentityLease(*observed.identity);
    return target;
}
TargetIdentity frozenTraceTargetFromObservation(const Json& report,const ObservedIdentityLease& observed) {
    const auto target=referenceFromObservation(report,observed);
    try {verifyIdentityLease(*observed.identity);}
    catch(const Error& e) {
        if(e.code!="PROCESS_EXITED")throw;
        // Preserve the original object's identity, never reopen a numeric PID.
        FILETIME c{},exit{},kernel{},user{};
        if(GetProcessId(observed.identity->handle.h)!=target.pid ||
           !GetProcessTimes(observed.identity->handle.h,&c,&exit,&kernel,&user) ||
           ((std::uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime)!=observed.identity->created)invalid();
    }
    return target;
}
ObservedIdentityLease currentTraceRoot(const Result& observation,const IdentityLeases& leases) {
    if(observation.exitCode)invalid();
    try {
        const auto last=lastProcessCycle(observation.report);
        const ObservedIdentityLease* selected=nullptr;
        for(const auto& p:observation.report.at("runtimeObservation").at("processes")) {
            if(p.at("cycle")!=last || !p.at("parentId").is_null())continue;
            for(const auto& lease:leases)if(lease.cycle==last && lease.processEvidenceId==p.at("evidenceId").get<std::string>()) {
                if(selected)invalid();selected=&lease;
            }
        }
        if(!selected)invalid();
        (void)traceTargetFromObservation(observation.report,*selected);
        return *selected;
    } catch(const Error&) {throw;} catch(const Json::exception&) {invalid();}
}
}
