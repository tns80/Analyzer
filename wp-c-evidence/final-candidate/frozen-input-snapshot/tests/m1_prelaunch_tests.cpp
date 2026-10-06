#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "m1_instrumentation_asset.h"
#include "m1_dll_identity.h"
using namespace analyzer;
using analyzer::m1::InstrumentationAsset;
namespace {
fs::path binaries(){wchar_t path[32768]{};DWORD n=GetModuleFileNameW(nullptr,path,32768);if(!n||n>=32768)throw std::runtime_error("Cannot locate component binary");return fs::path(std::wstring(path,n)).parent_path();}
}
TEST_CASE("fixed DLL preflight accepts actual asset and rejects missing or wrong identity"){
 auto dll=(binaries()/L"analyzer-m1-instrumentation.dll").wstring();
 InstrumentationAsset asset(dll,M1_DLL_SHA256,M1_DLL_BYTES);CHECK(asset.handle.h!=INVALID_HANDLE_VALUE);CHECK(asset.release());
 auto missing=fs::path(ANALYZER_M1_PRELAUNCH_ROOT)/L"missing";fs::create_directories(missing);missing/=L"analyzer-m1-instrumentation.dll";REQUIRE_FALSE(fs::exists(missing));
 try{InstrumentationAsset absent(missing.wstring(),M1_DLL_SHA256,M1_DLL_BYTES);FAIL("Missing asset accepted");}catch(const Error& e){CHECK(e.exitCode==5);CHECK(e.code=="M1_ASSET_MISSING");}
 try{InstrumentationAsset wrong(dll,std::string(64,'0'),M1_DLL_BYTES);FAIL("Wrong identity accepted");}catch(const Error& e){CHECK(e.exitCode==5);CHECK(e.code=="M1_ASSET_HASH_MISMATCH");}
 try{InstrumentationAsset wrong(dll,M1_DLL_SHA256,M1_DLL_BYTES+1);FAIL("Wrong size accepted");}catch(const Error& e){CHECK(e.exitCode==5);CHECK(e.code=="M1_ASSET_IDENTITY_MISMATCH");}
}
TEST_CASE("legacy EXE File still accepts EXE and rejects DLL"){
 File exe((binaries()/L"m1_oracle_fixture.exe").wstring());CHECK(exe.handle.h!=INVALID_HANDLE_VALUE);
 try{File rejected((binaries()/L"analyzer-m1-instrumentation.dll").wstring());FAIL("EXE File accepted DLL");}catch(const Error& e){CHECK(e.exitCode==3);CHECK(e.code=="INPUT_TYPE");CHECK(std::string(e.what())=="Expected .exe extension");}
}
