#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include <nlohmann/json.hpp>
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <span>
#include <concepts>
#include <string>
static_assert(__cplusplus >= 202002L);
static_assert(std::integral<int>);
TEST_CASE("C++20 and pinned dependencies with Windows SDK link") {
    std::array<int, 3> data{1,2,3};
    std::span<const int> values(data);
    CHECK(values.size() == 3);
    nlohmann::json j={{"message","M0"},{"values",data}};
    CHECK(nlohmann::json::parse(j.dump())==j);
    CHECK(NLOHMANN_JSON_VERSION_MAJOR==3);
    CHECK(NLOHMANN_JSON_VERSION_MINOR==12);
    CHECK(NLOHMANN_JSON_VERSION_PATCH==0);
    BCRYPT_ALG_HANDLE handle=nullptr;
    const auto result=BCryptOpenAlgorithmProvider(&handle,BCRYPT_SHA256_ALGORITHM,nullptr,0);
    CHECK(result==0);
    if(handle) CHECK(BCryptCloseAlgorithmProvider(handle,0)==0);
    DWORD ignored=0;
    SetLastError(0);
    CHECK(GetFileVersionInfoSizeW(L"M0-deliberately-absent-file", &ignored)==0);
}
