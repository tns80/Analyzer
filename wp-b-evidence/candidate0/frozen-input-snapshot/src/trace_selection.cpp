#include "trace_selection.h"
#include <algorithm>
#include <map>
#include <set>
namespace analyzer::trace {
std::vector<TargetIdentity> frozenAttemptQueue(const std::string& root,std::vector<TargetIdentity> candidates) {
    const auto first=std::find_if(candidates.begin(),candidates.end(),[&](const auto& t){return t.processId==root;});
    if(first==candidates.end() || candidates.size()>128)throw Error(7,"IDENTITY_UNVERIFIED","traceSelection","Invalid frozen root/candidate set");
    std::iter_swap(candidates.begin(),first);
    std::set<std::string> ids;
    for(const auto& t:candidates)if(!ids.insert(t.processId).second)throw Error(7,"IDENTITY_UNVERIFIED","traceSelection","Duplicate frozen identity");
    std::sort(candidates.begin()+1,candidates.end(),[](const auto& a,const auto& b) {
        if(a.pid!=b.pid)return a.pid<b.pid;
        if(a.creationTimeTicks.size()!=b.creationTimeTicks.size())return a.creationTimeTicks.size()<b.creationTimeTicks.size();
        return a.creationTimeTicks<b.creationTimeTicks;
    });
    if(candidates.size()>16)candidates.resize(16);
    return candidates;
}
FrozenSelection freezeTraceSelection(const Result& observation,const IdentityLeases& leases,Scope scope) {
    if(scope!=Scope::root && scope!=Scope::existing_tree)throw Error(2,"ARGUMENT","traceSelection","Unknown scope");
    const auto root=currentTraceRoot(observation,leases);
    FrozenSelection frozen;frozen.observerCycle=root.cycle;
    const auto rootTarget=traceTargetFromObservation(observation.report,root);
    frozen.candidates.push_back(rootTarget);frozen.leases.push_back(root);
    if(scope==Scope::existing_tree) {
        std::map<std::string,const Json*> rows;
        for(const auto& p:observation.report.at("runtimeObservation").at("processes"))if(p.at("cycle")==root.cycle) {
            if(!rows.emplace(p.at("id").get<std::string>(),&p).second)throw Error(7,"IDENTITY_UNVERIFIED","traceSelection","Duplicate Observer identity");
        }
        std::set<std::string> selected{rootTarget.processId};bool changed=true;
        while(changed) {
            changed=false;
            for(const auto& [id,p]:rows) {
                if(selected.count(id) || p->at("parentId").is_null())continue;
                const auto parentId=p->at("parentId").get<std::string>();
                if(!selected.count(parentId))continue;
                const auto parent=rows.at(parentId);
                if(p->at("parentPid")!=parent->at("pid") ||
                   !runtimeParent(std::stoull(parent->at("creationTimeTicks").get<std::string>()),
                                  std::stoull(p->at("creationTimeTicks").get<std::string>())))
                    throw Error(7,"IDENTITY_UNVERIFIED","traceSelection","Invalid Observer parent relationship");
                const ObservedIdentityLease* held=nullptr;
                for(const auto& lease:leases)if(lease.cycle==root.cycle && p->at("evidenceId")==lease.processEvidenceId) {
                    if(held)throw Error(7,"IDENTITY_UNVERIFIED","traceSelection","Duplicate retained lease");held=&lease;
                }
                if(!held)throw Error(7,"IDENTITY_UNVERIFIED","traceSelection","Observer fact has no retained lease");
                frozen.candidates.push_back(frozenTraceTargetFromObservation(observation.report,*held));
                frozen.leases.push_back(*held);selected.insert(id);changed=true;
            }
        }
    }
    std::sort(frozen.candidates.begin()+1,frozen.candidates.end(),[](const auto& a,const auto& b){
        return a.pid<b.pid || (a.pid==b.pid && a.creationTimeTicks.size()<b.creationTimeTicks.size()) ||
            (a.pid==b.pid && a.creationTimeTicks.size()==b.creationTimeTicks.size() && a.creationTimeTicks<b.creationTimeTicks);
    });
    frozen.attemptQueue=frozenAttemptQueue(rootTarget.processId,frozen.candidates);
    frozen.frozenAt=now();return frozen;
}
}
