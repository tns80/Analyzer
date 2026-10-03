// INTERNAL offline PDB reader using installed pinned Visual Studio DIA. No target operations.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dia2.h>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <nlohmann/json.hpp>
using Json=nlohmann::json;
void check(HRESULT hr){if(FAILED(hr))throw std::runtime_error("DIA HRESULT "+std::to_string(static_cast<unsigned long>(hr)));}
std::string utf8(BSTR name){if(!name)return {};const int n=WideCharToMultiByte(CP_UTF8,0,name,-1,nullptr,0,nullptr,nullptr);std::string s(n,0);WideCharToMultiByte(CP_UTF8,0,name,-1,s.data(),n,nullptr,nullptr);s.pop_back();SysFreeString(name);return s;}
int wmain(int argc,wchar_t** argv){try{
    if(argc!=3)return 2;const std::filesystem::path root=argv[1],out=argv[2];
    std::ifstream in(out/L"input.json");Json j=Json::parse(in);
    check(CoInitialize(nullptr));HMODULE dll=LoadLibraryExW(L"C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\DIA SDK\\bin\\amd64\\msdia140.dll",nullptr,LOAD_WITH_ALTERED_SEARCH_PATH);
    if(!dll)throw std::runtime_error("DIA DLL error "+std::to_string(GetLastError()));
    auto get=reinterpret_cast<HRESULT (STDAPICALLTYPE*)(REFCLSID,REFIID,LPVOID*)>(GetProcAddress(dll,"DllGetClassObject"));
    IClassFactory* factory=nullptr;check(get(__uuidof(DiaSource),IID_IClassFactory,reinterpret_cast<void**>(&factory)));
    IDiaDataSource* data=nullptr;check(factory->CreateInstance(nullptr,__uuidof(IDiaDataSource),reinterpret_cast<void**>(&data)));factory->Release();
    const auto pdb=root/L"build/n9-ready-symbol-diagnostic-02/trace_report_admission_tests.pdb";
    check(data->loadDataFromPdb(pdb.c_str()));IDiaSession* session=nullptr;check(data->openSession(&session));
    for(auto& stack:j["stacks"])for(auto& f:stack["frames"]){if(!f.value("ownExecutable",false))continue;
        DWORD rva=f.at("rva").get<DWORD>();IDiaSymbol* symbol=nullptr;HRESULT hr=session->findSymbolByRVA(rva,SymTagFunction,&symbol);
        if(hr!=S_OK || !symbol){hr=session->findSymbolByRVA(rva,SymTagPublicSymbol,&symbol);}
        if(hr==S_OK && symbol){BSTR name=nullptr;symbol->get_name(&name);f["symbol"]=utf8(name);DWORD start=0;symbol->get_relativeVirtualAddress(&start);f["symbolOffset"]=rva-start;symbol->Release();}
        IDiaEnumLineNumbers* lines=nullptr;hr=session->findLinesByRVA(rva,1,&lines);
        if(hr==S_OK && lines){IDiaLineNumber* line=nullptr;ULONG fetched=0;if(lines->Next(1,&line,&fetched)==S_OK && fetched){DWORD n=0;line->get_lineNumber(&n);f["line"]=n;IDiaSourceFile* file=nullptr;line->get_sourceFile(&file);if(file){BSTR name=nullptr;file->get_fileName(&name);f["source"]=utf8(name);file->Release();}line->Release();}lines->Release();}
    }
    session->Release();data->Release();FreeLibrary(dll);CoUninitialize();std::ofstream save(out/L"resolved.json");save<<j.dump(2)<<'\n';return 0;
}catch(const std::exception& e){std::ofstream save(std::filesystem::path(argv[2])/L"error.log");save<<e.what();return 3;}}
