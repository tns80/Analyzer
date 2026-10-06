#pragma once
#include "trace_report_projection.h"
#include <array>
#include <map>
namespace analyzer::trace {
// Only byte totals, recipe hashes and indices into accepted facts. This policy
// cannot supply registrations/events to the final producer or replay them.
class ReportAdmission;
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
void n9ReadyLedgerMarker(const char*,const SessionModel*,const ReportAdmission*,const void*) noexcept;
#endif
class ReportAdmission final:public OutputAdmission {
public:
    struct Decision {std::uint64_t before=0,projected=0;std::int64_t delta=0;bool accepted=false;};
    ReportAdmission(const Json& prior,TraceReportContext);
    bool binding(const SessionModel&,const BindingRegistration&)override;
    bool ready(const SessionModel&,std::span<const BindingRegistration>)override;
    bool coverage(const SessionModel&,const Coverage&)override;
    bool event(const SessionModel&,const TraceEvent&)override;
    bool notice(const SessionModel&,const BackendNotice&)override;
    void committed(const SessionModel&)noexcept override;
    void discard()noexcept override{
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
        n9ReadyLedgerMarker("READY_DISCARD",context_.model,this,diagnosticPlanPointer());
#endif
        pending_.reset();
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
        n9ReadyLedgerMarker("READY_RECEIPT_DTOR",context_.model,this,nullptr);
#endif
    }
    void reset(const SessionModel&)override;
    void changed(const SessionModel&)noexcept override;
    std::size_t residentBytes()const noexcept override;
    std::size_t pendingResidentBytes()const noexcept override;
    std::optional<std::uint64_t> refusedEvent(const EventEntry&)override;
    Decision previewEvent(const SessionModel&,const TraceEvent&)const;
    Decision previewCoverage(const SessionModel&,const Coverage&)const;
    const Decision& lastDecision()const{return last_;}
    std::uint64_t charge()const{return control_+data_;}
    std::uint64_t reconcile(const Json& finalReport)const;
    static std::uint64_t terminalMaximumDelta();
    static bool fits(std::uint64_t value){return value<=reportprojection::normalCeiling;}
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
    const void* diagnosticPlanPointer()const noexcept{return pending_?std::addressof(*pending_):nullptr;}
#endif
#ifdef ANALYZER_TESTING
    std::string committedFingerprint()const;
#endif
private:
    struct AggregateBytes {std::size_t first=0,last=0;std::uint64_t count=0,refs=0,header=0,evidence=0;};
    struct FindingBytes {std::uint64_t refs=0,statusBytes=0;};
    struct Control {std::uint64_t bytes=0;std::map<std::string,FindingBytes> findings;};
    using AggregateMap=std::map<std::string,AggregateBytes>;
    struct Plan {bool event=false;std::string aggregateKey,findingKey;AggregateBytes aggregate;Control control;std::uint64_t data=0;
        AggregateMap::node_type node;AggregateBytes* old=nullptr;FindingBytes* finding=nullptr;};
    const Json& prior_;TraceReportContext context_;
    std::map<std::string,AggregateBytes> aggregates_;
    std::map<std::string,FindingBytes> findings_;
    // Finite ID digests for known-loss de-duplication, not a rejected event store.
    std::array<std::array<unsigned char,32>,20000> refused_{};
    std::size_t refusedCount_=0;
    std::map<std::string,std::uint64_t> refusedPerProcess_;
    std::uint64_t control_=0,data_=0;bool blocked_=false;
    std::optional<Plan> pending_;Decision last_;
    Control control(const SessionModel&,const BindingState* replacement=nullptr,
        const BackendNotice* candidate=nullptr,std::span<const BindingRegistration> initial={})const;
    Plan eventPlan(const SessionModel&,const TraceEvent&)const;
    bool choose(Plan);
    static std::string findingKey(const BindingRegistration&);
};
std::shared_ptr<ReportAdmission> installN9ReportAdmission(SessionModel&,const Json&,TraceReportContext);
}
