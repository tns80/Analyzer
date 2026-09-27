cmake_minimum_required(VERSION 3.24)
project(AnalyzerFixtures LANGUAGES CXX RC)
add_executable(native_no_tz ../native.cpp)
add_executable(native_tz ../native.cpp)
target_compile_definitions(native_tz PRIVATE WITH_TIMEZONE)
add_executable(metadata ../native.cpp ../metadata.rc)

add_executable(fixed_metadata ../native.cpp ../fixed.rc)

add_executable(canary ../canary.cpp)
