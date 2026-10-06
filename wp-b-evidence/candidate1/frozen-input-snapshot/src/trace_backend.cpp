#include "trace_backend.h"
#include "core.h"
#include <charconv>
#include <set>
#include <regex>

namespace analyzer::trace {
std::string codeName(FailureCode code) {
    switch (code) {
#define TRACE_CODE(name, value) case FailureCode::name: return value;
    TRACE_CODE(not_observed, "NOT_OBSERVED")
    TRACE_CODE(identity_unverified, "IDENTITY_UNVERIFIED")
    TRACE_CODE(target_identity_mismatch, "TARGET_IDENTITY_MISMATCH")
    TRACE_CODE(architecture_unsupported, "ARCHITECTURE_UNSUPPORTED")
    TRACE_CODE(attach_denied, "ATTACH_DENIED")
    TRACE_CODE(backend_unavailable, "BACKEND_UNAVAILABLE")
    TRACE_CODE(backend_policy_rejected, "BACKEND_POLICY_REJECTED")
    TRACE_CODE(process_exited, "PROCESS_EXITED")
    TRACE_CODE(child_disappeared, "CHILD_DISAPPEARED")
    TRACE_CODE(api_unavailable, "API_UNAVAILABLE")
    TRACE_CODE(hook_install_failed, "HOOK_INSTALL_FAILED")
    TRACE_CODE(script_error, "SCRIPT_ERROR")
    TRACE_CODE(protocol_error, "PROTOCOL_ERROR")
    TRACE_CODE(ipc_error, "IPC_ERROR")
    TRACE_CODE(trace_timeout, "TRACE_TIMEOUT")
    TRACE_CODE(trace_budget_exceeded, "TRACE_BUDGET_EXCEEDED")
    TRACE_CODE(trace_cancelled, "TRACE_CANCELLED")
    TRACE_CODE(cleanup_unconfirmed, "CLEANUP_UNCONFIRMED")
    TRACE_CODE(process_budget, "PROCESS_BUDGET")
#undef TRACE_CODE
    }
    throw std::invalid_argument("Invalid trace failure code");
}
std::optional<TraceFailure> validateRequest(const SessionRequest& r) {
    auto bad = [](std::string message) -> std::optional<TraceFailure> {
        return TraceFailure{FailureCode::protocol_error, Stage::prepare, {}, {}, {}, std::move(message)};
    };
    static const std::regex session("trace:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    if (!std::regex_match(r.sessionId, session) || r.nonce.size()!=32 ||
        r.nonce.find_first_not_of("0123456789abcdef")!=std::string::npos) return bad("Invalid session identity or nonce");
    const auto& l=r.limits;
    if (r.profile!="tz-core-1" || !l.durationMs || l.durationMs>30000 || !l.maxEvents || l.maxEvents>20000 ||
        l.maxProcesses!=16 || l.maxRawBytes!=16*1024*1024 || l.maxTraceBytes!=48*1024*1024 ||
        l.prepareTimeoutMs!=10000 || l.cleanupTimeoutMs!=3000) return bad("Profile or limits outside fixed contract");
    if (r.targets.empty() || r.targets.size()>l.maxProcesses || r.targets.front().processId!=r.rootProcessId ||
        (r.scope==Scope::root && r.targets.size()!=1) || (r.scope!=Scope::root && r.scope!=Scope::existing_tree)) return bad("Invalid frozen attempt queue");
    std::set<std::string> ids;
    for (const auto& t:r.targets) {
        std::uint64_t ticks=0;
        auto [end, error]=std::from_chars(t.creationTimeTicks.data(),t.creationTimeTicks.data()+t.creationTimeTicks.size(),ticks);
        if (!t.pid || !ticks || error!=std::errc{} || end!=t.creationTimeTicks.data()+t.creationTimeTicks.size() ||
            t.creationTimeTicks!=std::to_string(ticks) || t.processId!="p:"+std::to_string(t.pid)+":"+t.creationTimeTicks ||
            !ids.insert(t.processId).second || t.path.empty() || t.path.size()>8192 || t.path.find('\0')!=std::string::npos ||
            t.processEvidenceId.size()!=66 || t.processEvidenceId.substr(0,2)!="r:" ||
            t.processEvidenceId.substr(2).find_first_not_of("0123456789abcdef")!=std::string::npos) return bad("Invalid Observer identity");
        try { if (utf8(wide(t.path))!=t.path) return bad("Identity path must be lossless UTF8"); }
        catch (const std::exception&) { return bad("Identity path must be UTF8"); }
    }
    return {};
}
static std::string bindingCanonicalInput(const std::string& sessionId,const BindingRegistration& b) {
    // Fixed seven-field recipe. Only scalar Json values are owned here:
    // their destruction never enters the allocating array/object traversal.
    std::string input="[";
    const auto string=[&](const std::string& value){input+=Json(value).dump();};
    const auto optional=[&](const std::optional<std::string>& value){
        if(value)string(*value);else input+="null";
    };
    string(sessionId);input+=',';string(b.processId);input+=',';optional(b.api);
    input+=",[";
    bool first=true;
    for(const auto& candidate:b.apiCandidates){
        if(!first)input+=',';first=false;string(candidate);
    }
    input+="],";optional(b.implementationModulePath);input+=',';optional(b.address);
    input+=',';input+=Json(b.generation).dump();input+=']';
    return input;
}
std::string bindingId(const std::string& sessionId, const BindingRegistration& b) {
    return "tb:"+sha256(bindingCanonicalInput(sessionId,b));
}
#ifdef ANALYZER_TESTING
namespace testing {
std::string bindingIdCanonicalBytes(const std::string& sessionId,const BindingRegistration& b) {
    return bindingCanonicalInput(sessionId,b);
}
}
#endif
std::string descriptorId(const BackendDescriptor& d) {
    Json architectures=Json::array();
    for (auto a:d.targetArchitectures) architectures.push_back(a==Architecture::x64?"x64":a==Architecture::x86?"x86":"unknown");
    return "backend:"+sha256(Json({{"name",d.name},{"version",d.version},{"buildId",d.buildId},
        {"policyId",d.policyId},{"hostArchitecture",d.hostArchitecture},{"targetArchitectures",architectures},
        {"agentBuildHash",d.agentBuildHash}}).dump());
}
}
