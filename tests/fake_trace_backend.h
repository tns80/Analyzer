#pragma once
#include "trace_backend.h"
#include <algorithm>
#include <deque>

namespace analyzer::trace::testing {
// Test seam only: never linked into analyzer, never selected by a product CLI.
class FakeBackend final : public ITraceBackend {
public:
    BackendDescriptor describe() const override {
        return {"FakeBackend","test-only","controlled-seam","analyzer-observe-only-1","x64",
            {Architecture::x64},{Architecture::x64,Architecture::x86},
            {"api_entry","caller_module","existing_targets"},std::string(64,'a')};
    }
    Outcome<SessionHandle> start(const SessionRequest& request) override {
        if (active_) return failure("Session already active");
        if (auto invalid=validateRequest(request)) return *invalid;
        active_=true; stopped_=false; closed_=false; handle_.value++; queue_.clear();
        return handle_;
    }
    void enqueue(BackendNotice notice) { queue_.push_back(std::move(notice)); }
    std::vector<BackendNotice> poll(SessionHandle handle,std::uint32_t maxItems,std::uint32_t timeoutMs) override {
        if (!valid(handle) || !maxItems || maxItems>256 || timeoutMs>50) return {failure("Invalid poll")};
        std::vector<BackendNotice> result;
        while (!queue_.empty() && result.size()<maxItems) { result.push_back(std::move(queue_.front())); queue_.pop_front(); }
        return result;
    }
    void requestStop(SessionHandle handle,StopReason) override {
        if (valid(handle) && !stopped_) { stopped_=true; ++stopCalls; }
    }
    CleanupResult close(SessionHandle handle,std::uint32_t deadlineMs) override {
        if (handle!=handle_ || !handle.value || deadlineMs>3000) return {CleanupStatus::unconfirmed,{}, {failure("Invalid close")}};
        if (!closed_) { requestStop(handle,StopReason::cancelled); active_=false; closed_=true; queue_.clear(); ++closeCalls; }
        return {CleanupStatus::complete,{}, {}};
    }
    unsigned stopCalls=0,closeCalls=0;
private:
    static TraceFailure failure(std::string text) { return {FailureCode::protocol_error,Stage::prepare,{},{},{},std::move(text)}; }
    bool valid(SessionHandle h) const { return active_ && h==handle_; }
    bool active_=false,stopped_=false,closed_=false;
    SessionHandle handle_;
    std::deque<BackendNotice> queue_;
};
}
