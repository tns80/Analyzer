#pragma once
#include <map>
#include <set>
#include <string>
namespace analyzer::trace {
// Control-path bookkeeping over ALREADY accepted registration/window IDs.
// No registration validation, generation/event model, or synthetic coverage.
class InitialCoverageBarrier {
public:
    void initialAccepted(const std::string& process,const std::set<std::string>& resolvedIds){expected_[process]=resolvedIds;}
    void windowAccepted(const std::string& process,const std::string& binding,bool opening) {
        const auto it=expected_.find(process);
        if(opening && it!=expected_.end() && it->second.contains(binding))opened_[process].insert(binding);
    }
    void bindingFailed(const std::string& process,const std::string& binding) {
        if(expected_.contains(process))expected_.at(process).erase(binding);
        if(opened_.contains(process))opened_.at(process).erase(binding);
    }
    bool complete(const std::set<std::string>& eligible)const {
        if(eligible.empty())return false;
        bool hasActualWindow=false;
        for(const auto& process:eligible) {
            const auto e=expected_.find(process),o=opened_.find(process);
            if(e==expected_.end())return false;
            if(!e->second.empty()) {
                if(o==opened_.end() || o->second!=e->second)return false;
                hasActualWindow=true;
            }
        }
        return hasActualWindow;
    }
private:
    std::map<std::string,std::set<std::string>> expected_,opened_;
};
}
