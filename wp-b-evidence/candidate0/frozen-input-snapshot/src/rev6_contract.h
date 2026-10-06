#pragma once
#include "core.h"
#include <array>
namespace analyzer::rev6 {
inline constexpr unsigned revision=6;
inline constexpr std::uint64_t mappingBytes=65536,queueSlots=256,slotBytes=96,maxEvents=1024,additionBytes=8388608,terminalReserve=16384;
inline constexpr std::array<const char*,4> apis={"GetLocalTime","GetTimeZoneInformation","GetDynamicTimeZoneInformation","SystemTimeToTzSpecificLocalTime"};
struct Request {
 enum class Entry {analyze,observe,trace,run} entry=Entry::analyze;
 enum class Input {exe,pid,baseline} input=Input::exe;
 bool pidSelected=false;
};
struct ExitFacts {bool argument=false;int input=0;bool internal=false,output=false,observe=false;};
Json emptyObservation(const char* status="not_run");
std::string evidenceId(const Json& fact);
Json processEvidence(const Json& observation);
Json apiEvidence(const Json& observation,const Json& event);
Json backendDescriptor(std::string buildId,std::string dllSha256);
int exitCode(const ExitFacts&,bool behavioralGap);
void projectReport(Result&,const Request&,Json observation=emptyObservation(),bool backendEligible=false,const ExitFacts& facts={});
void validateReport(const Json&);
void validateAnyReport(const Json&,const Json* prior=nullptr);
std::uint64_t behavioralAdditionsBytes(const Json&);
std::string serializeReport(const Json&);
}
