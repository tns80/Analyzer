#pragma once
#include "core.h"
#include "trace_backend.h"
#include <span>
#include <string_view>
namespace analyzer::trace {
// Structural validation never authenticates a timestamp's source. The report
// producer supplies the existing normalized window for the semantic comparison.
bool reportUtc(std::string_view);
bool reportU64(const Json&,bool allowZero=true);
void reportObject(const Json&,std::initializer_list<std::string_view> required);
void validateReportWindow(const Json&,const CoverageWindow* actualWindow=nullptr);
bool notObservedWindowEligible(std::span<const CoverageWindow>,CleanupStatus,
    bool knownLoss,bool lossUnknown,bool otherFailure,std::size_t retainedEntries);
}
