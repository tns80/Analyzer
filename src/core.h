#pragma once
#include <windows.h>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>
#include <stdexcept>
#include <cstdint>
#include <filesystem>
namespace analyzer {
using Json=nlohmann::json;
namespace fs=std::filesystem;
struct Error:std::runtime_error {
 int exitCode; std::string code,stage; DWORD native;
 Error(int x,std::string c,std::string s,std::string m,DWORD n=0):runtime_error(m),exitCode(x),code(std::move(c)),stage(std::move(s)),native(n){}
};
struct Handle {
 HANDLE h=INVALID_HANDLE_VALUE;
 Handle()=default;
 explicit Handle(HANDLE x):h(x){}
 ~Handle(){if(h!=INVALID_HANDLE_VALUE) CloseHandle(h);}
 Handle(const Handle&)=delete; Handle& operator=(const Handle&)=delete;
 Handle(Handle&& o) noexcept:h(o.h){o.h=INVALID_HANDLE_VALUE;}
 Handle& operator=(Handle&& o) noexcept {if(this!=&o){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);h=o.h;o.h=INVALID_HANDLE_VALUE;}return *this;}
};
std::string utf8(const std::wstring&);
std::wstring wide(const std::string&);
std::string lower(std::string);
std::wstring localPath(const std::wstring&);
std::wstring extended(const std::wstring&);
std::string timestamp(FILETIME);
std::string now();
std::vector<Handle> protectPath(const std::wstring&,bool allowMissing=false);
struct File {
 std::wstring path; std::vector<Handle> parents; Handle handle; BY_HANDLE_FILE_INFORMATION initial{}; uint64_t size=0;
 explicit File(const std::wstring&);
 std::vector<uint8_t> read(uint64_t,size_t);
 void check();
 std::string hash();
};
std::string sha256(const std::string&);
struct Section {uint32_t va,virtualSize,raw,rawSize;};
struct Pe {
 File& file; bool is64=false; uint32_t headers=0; uint64_t imageBase=0; std::vector<Section> sections;
 std::vector<std::pair<uint32_t,uint32_t>> dirs;
 Pe(File&,Json&);
 uint64_t map(uint32_t,size_t)const;
 std::pair<uint32_t,uint32_t> dir(size_t i)const {return i<dirs.size()?dirs[i]:std::pair<uint32_t,uint32_t>{0,0};}
};
struct Result {Json report;int exitCode=0;};
Json envelope(const std::wstring&);
void diagnostic(Json&,std::string,std::string,std::string,std::string,DWORD=0);
void partial(Json&,const std::string&,const std::string&,const std::string&);
Result analyze(const std::wstring&);
std::string summary(const Json&);
void collectImports(Pe&,Json&);
int versionResourceState(Pe&);
void collectMetadata(File&,Json&,int);
void collectDirectory(File&,Json&);
void applyRules(Json&);
std::string evidence(Json&,std::string,std::string,std::string,std::string,std::string,Json,std::string);
void exportReport(const std::wstring&,const Json&,const std::string&);
}

namespace analyzer { std::vector<std::string> fixedPaths(const std::wstring&); }

namespace analyzer { std::wstring handlePath(HANDLE); }

#ifdef ANALYZER_TESTING
namespace analyzer { void testOutputFault(bool); }
#endif

#ifdef ANALYZER_TESTING
namespace analyzer { void testMetadataLimit(bool); void testProbeBudget(bool); }
#endif
