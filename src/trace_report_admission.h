#pragma once
#include "trace_report_projection.h"
#include <array>
#include <map>
namespace analyzer::trace {
// Only byte totals, recipe hashes and indices into accepted facts. This policy
// cannot supply registrations/events to the final producer or replay them.
class ReportAdmission final:public OutputAdmission {
public:
    struct Decision {std::uint64_t before=0,projected=0;std::int64_t delta=0;bool accepted=false;};
    ReportAdmission(const Json& prior,TraceReportContext);
    bool binding(const SessionModel&,const BindingRegistration&)override;
    bool coverage(const SessionModel&,const Coverage&)override;
    bool event(const SessionModel&,const TraceEvent&)override;
    bool notice(const SessionModel&,const BackendNotice&)override;
    void committed(const SessionModel&)override;
    void reset(const SessionModel&)override;
    void changed(const SessionModel&)override;
    std::optional<std::uint64_t> refusedEvent(const EventEntry&)override;
    Decision previewEvent(const SessionModel&,const TraceEvent&)const;
    Decision previewCoverage(const SessionModel&,const Coverage&)const;
    const Decision& lastDecision()const{return last_;}
    std::uint64_t charge()const{return control_+data_;}
    std::uint64_t reconcile(const Json& finalReport)const;
    static bool fits(std::uint64_t value){return value<=reportprojection::normalCeiling;}
private:
    struct AggregateBytes {std::size_t first=0,last=0;std::uint64_t count=0,refs=0,header=0,evidence=0;};
    struct FindingBytes {std::uint64_t refs=0,statusBytes=0;};
    struct Control {std::uint64_t bytes=0;std::map<std::string,FindingBytes> findings;};
    struct Plan {bool event=false;std::string aggregateKey,findingKey;AggregateBytes aggregate;Control control;std::uint64_t data=0,statusDebit=0;};
    const Json& prior_;TraceReportContext context_;
    std::map<std::string,AggregateBytes> aggregates_;
    std::map<std::string,FindingBytes> findings_;
    // Finite ID digests for known-loss de-duplication, not a rejected event store.
    std::array<std::array<unsigned char,32>,20000> refused_{};
    std::size_t refusedCount_=0;
    std::map<std::string,std::uint64_t> refusedPerProcess_;
    std::uint64_t control_=0,data_=0,statusDebit_=0;bool blocked_=false;
    Plan pending_;Decision last_;
    Control control(const SessionModel&,const BindingState* replacement=nullptr,
        const BackendNotice* candidate=nullptr,const TraceReportContext* finalContext=nullptr)const;
    Plan eventPlan(const SessionModel&,const TraceEvent&)const;
    std::int64_t coverageDelta(const SessionModel&,const BindingState*,const BackendNotice*)const;
    void refreshCoverage(const SessionModel&);
    bool choose(Plan);
    static std::string findingKey(const BindingRegistration&);
};
}
