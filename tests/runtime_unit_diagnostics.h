#pragma once
// Diagnostic build only. No product option, public field, retry or API change.
#include "runtime.h"
#include <tlhelp32.h>
#include <chrono>
#include <fstream>
#include <map>
#include <mutex>
#include <doctest/doctest.h>
namespace runtime_unit_diag {
using analyzer::Json;using Clock=std::chrono::steady_clock;
inline Json api=Json::array();inline std::map<std::uintptr_t,DWORD> snapshots;
inline std::string caseId;inline unsigned caseOrdinal=0,observationOrdinal=0;
inline int cycle=-1;inline bool collecting=false,sinkFailed=false;
inline Clock::time_point epoch;inline std::ofstream output;
inline Json faultState(){const auto& f=analyzer::runtimeFaults();return {{"badLength",f.badLength},{"processCycle",f.processCycle},{"moduleCycle",f.moduleCycle},{"processError",f.processError},{"moduleError",f.moduleError},{"firstModuleCycle",f.firstModuleCycle},{"nextModuleCycle",f.nextModuleCycle},{"processLimit",f.processLimit},{"moduleLimit",f.moduleLimit},{"unknownArchitecture",f.unknownArchitecture},{"denyRoot",f.denyRoot}};}
inline auto micros(){return std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-epoch).count();}
inline void append(Json row)noexcept {
    const auto saved=GetLastError();try{if(collecting){if(api.size()>=32768)sinkFailed=true;else {row["ordinal"]=api.size()+1;row["atUs"]=micros();row["cycle"]=cycle;api.push_back(std::move(row));}}}catch(...){sinkFailed=true;}SetLastError(saved);
}
inline void retry(DWORD pid,unsigned index,unsigned ordinal)noexcept {
    const auto saved=GetLastError();try{append({{"kind","RETRY_ENTRY"},{"pid",pid},{"cycleIndex",index},{"retryOrdinal",ordinal+1},{"faultState",faultState()}});}catch(...){sinkFailed=true;}SetLastError(saved);
}
inline HANDLE createSnapshot(DWORD flags,DWORD pid)noexcept {
    const auto started=Clock::now();const auto handle=::CreateToolhelp32Snapshot(flags,pid);const auto error=GetLastError();
    if(collecting && (flags&TH32CS_SNAPPROCESS))++cycle;
    try {if(collecting && handle!=INVALID_HANDLE_VALUE)snapshots[reinterpret_cast<std::uintptr_t>(handle)]=pid;
        append({{"api","CreateToolhelp32Snapshot"},{"flags",flags},{"pid",pid},{"succeeded",handle!=INVALID_HANDLE_VALUE},
            {"nativeError",handle==INVALID_HANDLE_VALUE?Json(error):Json(nullptr)},{"durationUs",std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-started).count()}});
    }catch(...){sinkFailed=true;}SetLastError(error);return handle;
}
inline BOOL processFirst(HANDLE h,LPPROCESSENTRY32W p)noexcept {
    const auto result=::Process32FirstW(h,p);const auto error=GetLastError();
    try{append({{"api","Process32FirstW"},{"succeeded",result!=FALSE},{"nativeError",result?Json(nullptr):Json(error)},
        {"pid",result?Json(p->th32ProcessID):Json(nullptr)},{"parentPid",result?Json(p->th32ParentProcessID):Json(nullptr)}});}catch(...){sinkFailed=true;}SetLastError(error);return result;
}
inline BOOL processNext(HANDLE h,LPPROCESSENTRY32W p)noexcept {
    const auto result=::Process32NextW(h,p);const auto error=GetLastError();
    // Preserve snapshot/end/error and selected own/child rows; avoid allocating
    // JSON for unrelated successful rows before the timing-sensitive snapshot.
    try{if(!result || p->th32ProcessID==GetCurrentProcessId() || p->th32ParentProcessID==GetCurrentProcessId())append({{"api","Process32NextW"},{"succeeded",result!=FALSE},{"nativeError",result?Json(nullptr):Json(error)},
        {"pid",result?Json(p->th32ProcessID):Json(nullptr)},{"parentPid",result?Json(p->th32ParentProcessID):Json(nullptr)}});}catch(...){sinkFailed=true;}SetLastError(error);return result;
}
inline BOOL moduleFirst(HANDLE h,LPMODULEENTRY32W p)noexcept {
    const auto result=::Module32FirstW(h,p);const auto error=GetLastError();
    try{append({{"api","Module32FirstW"},{"succeeded",result!=FALSE},{"nativeError",result?Json(nullptr):Json(error)},
        {"pid",snapshots[reinterpret_cast<std::uintptr_t>(h)]},{"path",result?Json(analyzer::utf8(p->szExePath)):Json(nullptr)}});}catch(...){sinkFailed=true;}SetLastError(error);return result;
}
inline BOOL moduleNext(HANDLE h,LPMODULEENTRY32W p)noexcept {
    const auto result=::Module32NextW(h,p);const auto error=GetLastError();
    try{append({{"api","Module32NextW"},{"succeeded",result!=FALSE},{"nativeError",result?Json(nullptr):Json(error)},
        {"pid",snapshots[reinterpret_cast<std::uintptr_t>(h)]},{"path",result?Json(analyzer::utf8(p->szExePath)):Json(nullptr)}});}catch(...){sinkFailed=true;}SetLastError(error);return result;
}
inline void write(const Json& row)noexcept {const auto saved=GetLastError();try{output<<row.dump()<<'\n';output.flush();if(!output)sinkFailed=true;}catch(...){sinkFailed=true;}SetLastError(saved);}
inline void initialize() {
    wchar_t p[32768];const auto n=GetModuleFileNameW(nullptr,p,32768);if(!n || n==32768)throw std::runtime_error("diagnostic binary path");
    const auto binary=std::filesystem::path(std::wstring(p,n));
    output.open(binary.parent_path()/("runtime-diag-"+std::to_string(GetCurrentProcessId())+".jsonl"),std::ios::binary|std::ios::trunc);
    if(!output)throw std::runtime_error("diagnostic output");
    write({{"kind","TEST_ONLY_RUNTIME_DIAGNOSTIC_START"},{"binaryPath",analyzer::utf8(binary.wstring())},{"pid",GetCurrentProcessId()},
        {"binarySHA256","BOUND_BY_EXTERNAL_RUN_MANIFEST"},{"targetAttach","NOT_RUN"},{"semantics","same calls/results/errors/retries; diagnostics add timing/IO overhead"}});
}
inline analyzer::Result observe(const analyzer::ObserveOptions& o) {
    ++observationOrdinal;api=Json::array();snapshots.clear();cycle=-1;sinkFailed=false;epoch=Clock::now();
    const auto before=faultState();collecting=true;
    auto result=analyzer::observe(o);collecting=false;
    write({{"kind","ACTUAL_OBSERVER_RESULT"},{"caseId",caseId},{"caseOrdinal",caseOrdinal},{"observationOrdinal",observationOrdinal},
        {"pid",o.pid},{"cycles",o.cycles},{"intervalMs",o.intervalMs},{"faultStateBefore",before},{"faultStateAfter",faultState()},
        {"exitCode",result.exitCode},{"runtimeStatus",result.report.at("runtimeObservation").at("status")},
        {"diagnostics",result.report.at("diagnostics")},{"apiCallsAndRetries",api},{"sinkFailed",sinkFailed},{"observerJSON",result.report}});
    return result;
}
#ifdef RUNTIME_DIAG_MAIN
struct Reporter:doctest::IReporter {
    explicit Reporter(const doctest::ContextOptions&){}
    void report_query(const doctest::QueryData&)override{}
    void test_run_start()override{initialize();}
    void test_run_end(const doctest::TestRunStats& s)override{write({{"kind","TEST_RUN_END"},{"failedCases",s.numTestCasesFailed},{"failedAsserts",s.numAssertsFailed},{"sinkFailed",sinkFailed}});}
    void test_case_start(const doctest::TestCaseData& s)override{caseId=s.m_name;++caseOrdinal;}
    void test_case_reenter(const doctest::TestCaseData&)override{}
    void test_case_end(const doctest::CurrentTestCaseStats&)override{write({{"kind","CASE_END"},{"caseId",caseId},{"faultState",faultState()}});}
    void test_case_exception(const doctest::TestCaseException& e)override{write({{"kind","CASE_EXCEPTION"},{"caseId",caseId},{"message",e.error_string.c_str()}});}
    void subcase_start(const doctest::SubcaseSignature&)override{}
    void subcase_end()override{}
    void log_assert(const doctest::AssertData& s)override{if(s.m_failed)write({{"kind","ASSERTION_FAIL"},{"caseId",caseId},{"expression",s.m_expr},{"sourceLine",s.m_line}});}
    void log_message(const doctest::MessageData&)override{}
    void test_case_skipped(const doctest::TestCaseData&)override{}
};
DOCTEST_REGISTER_LISTENER("runtime-persistence",1,Reporter);
#endif
}
