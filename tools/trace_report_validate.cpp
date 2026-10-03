// Standalone offline validator tool, never an Analyzer runtime/backend input.
#include "trace_report.h"
#include <fstream>
#include <iostream>
#include <set>
namespace {
analyzer::Json read(const std::filesystem::path& path){
    std::ifstream file(path,std::ios::binary);if(!file)throw std::invalid_argument("Cannot open report file");
    std::vector<std::set<std::string>> keys;
    return analyzer::Json::parse(file,[&](int depth,analyzer::Json::parse_event_t event,analyzer::Json& value){
        if(depth>64)throw std::invalid_argument("Report nesting exceeds64");
        if(event==analyzer::Json::parse_event_t::object_start)keys.emplace_back();
        if(event==analyzer::Json::parse_event_t::key && !keys.back().insert(value.get<std::string>()).second)throw std::invalid_argument("Duplicate report property");
        if(event==analyzer::Json::parse_event_t::object_end)keys.pop_back();return true;});
}
}
int wmain(int argc,wchar_t** argv){
    if(argc!=2 && argc!=3){std::cerr<<"Expected report path and optional preserved-prior path\n";return 2;}
    try{const auto report=read(argv[1]);std::optional<analyzer::Json> prior;if(argc==3)prior=read(argv[2]);
        analyzer::trace::validateTraceReport(report,prior?&*prior:nullptr);std::cout<<"{\"status\":\"PASS\",\"schemaRevision\":4}\n";return 0;}
    catch(const analyzer::Json::exception&){std::cerr<<"{\"status\":\"FAIL\",\"reason\":\"Invalid JSON or closed report fields\"}\n";return 1;}
    catch(const std::exception& e){std::cerr<<analyzer::Json({{"status","FAIL"},{"reason",e.what()}}).dump()<<'\n';return 1;}
}
