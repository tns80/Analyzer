#pragma once
#ifdef ANALYZER_N7_INTERNAL_PROGRESS
#include "trace_internal_progress.h"
#include <nlohmann/json.hpp>
#include <filesystem>
namespace analyzer::worker {
// Fixed own-binary directory + validated nonce; compile-only diagnostic output,
// not a product option, endpoint, inherited handle or BackendNotice.
class InternalProgressFile {
public:
    explicit InternalProgressFile(const std::string& nonce) {
        if(nonce.size()!=32 || nonce.find_first_not_of("0123456789abcdef")!=std::string::npos)throw std::runtime_error("INTERNAL nonce");
        std::wstring path(32768,L'\0');const auto size=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));
        if(!size || size>=path.size())throw std::runtime_error("INTERNAL own module path");path.resize(size);
        const auto name=std::filesystem::path(path).parent_path()/(L"n7-internal-"+std::wstring(nonce.begin(),nonce.end())+L".jsonl");
        file_=CreateFileW(name.c_str(),GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(file_==INVALID_HANDLE_VALUE)throw std::runtime_error("INTERNAL progress file create");
        InternalProgress::setSink([this](const InternalProgressRecord& r){write({{"kind","INTERNAL_DIAGNOSTIC_NOT_ACCEPTANCE"},{"ordinal",r.ordinal},{"tickMs",r.tickMs},
            {"processId",r.subject},{"stage",r.stage},{"action",r.action},{"thread",std::hash<std::thread::id>{}(r.thread)}});});
        N7_PROGRESS("worker","startup","sink_open");
    }
    ~InternalProgressFile() {
        const bool truncated=InternalProgress::truncated();const auto errors=InternalProgress::sinkFailures();InternalProgress::setSink({});
        try{write({{"kind","INTERNAL_SINK_END"},{"truncated",truncated},{"sinkFailures",errors}});}catch(...){}
        if(file_!=INVALID_HANDLE_VALUE)CloseHandle(file_);
    }
private:
    HANDLE file_=INVALID_HANDLE_VALUE;
    void write(const nlohmann::json& value) {
        const auto text=value.dump()+"\n";DWORD done=0;
        if(!WriteFile(file_,text.data(),static_cast<DWORD>(text.size()),&done,nullptr) || done!=text.size())throw std::runtime_error("INTERNAL progress write");
    }
};
}
#endif
