#pragma once
#include "core.h"
#include "process_identity.h"
namespace analyzer {
struct ObserveOptions { DWORD pid=0; std::wstring exe,baseline; unsigned cycles=3,intervalMs=250; };
struct RuntimeEvent {
 std::string id,type,sessionId,observedAt,processId,evidenceId; unsigned cycle=0; DWORD pid=0; Json modulePath=nullptr;
 Json json()const;
};
bool runtimeParent(uint64_t parentCreated,uint64_t childCreated);
std::string runtimeEvidenceId(const Json& fact);
std::vector<Json> normalizeRuntimeModules(std::vector<Json>);
Json runtimeEmpty();
void validateBaseline(const Json&);
Result observe(const ObserveOptions&);
Result observeWithStatic(const ObserveOptions&, Result staticResult);
void appendRuntimeCycle(Result&, DWORD rootPid, const std::vector<DWORD>& trackedPids={});
Result observeWithLeases(const ObserveOptions&, IdentityLeases&);
#ifdef ANALYZER_TESTING
struct RuntimeFaults { int processCycle=-1,moduleCycle=-1,nextModuleCycle=-1,firstModuleCycle=-1; DWORD processError=ERROR_ACCESS_DENIED,moduleError=ERROR_ACCESS_DENIED; unsigned badLength=0,processLimit=128,moduleLimit=1024; bool denyRoot=false,unknownArchitecture=false; };
RuntimeFaults& runtimeFaults();
#endif
}


