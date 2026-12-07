cmake_minimum_required(VERSION 3.24)
project(AnalyzerM1X86 VERSION 0.6.0 LANGUAGES CXX)
if(NOT WIN32 OR NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
 message(FATAL_ERROR "AnalyzerM1X86 requires Windows x86 (Win32) MSVC")
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(ANALYZER_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
if(NOT M1_GENERATED_DIR)
 set(M1_GENERATED_DIR "${CMAKE_BINARY_DIR}/m1-generated")
endif()
execute_process(
 COMMAND "${Python3_EXECUTABLE}" "${ANALYZER_ROOT}/tools/PrepareM1Build.py" "${ANALYZER_ROOT}" "${M1_GENERATED_DIR}"
 RESULT_VARIABLE m1_id_res
)
if(NOT m1_id_res EQUAL 0)
 message(FATAL_ERROR "PrepareM1Build.py failed for x86 sidecar")
endif()

add_library(detours_static_x86 STATIC
 "${ANALYZER_ROOT}/third_party/detours/src/detours.cpp"
 "${ANALYZER_ROOT}/third_party/detours/src/modules.cpp"
 "${ANALYZER_ROOT}/third_party/detours/src/disasm.cpp"
 "${ANALYZER_ROOT}/third_party/detours/src/image.cpp"
 "${ANALYZER_ROOT}/third_party/detours/src/creatwth.cpp"
 "${ANALYZER_ROOT}/third_party/detours/src/disolx86.cpp"
 "${ANALYZER_ROOT}/third_party/detours/src/disolx64.cpp"
 "${ANALYZER_ROOT}/third_party/detours/src/disolia64.cpp"
 "${ANALYZER_ROOT}/third_party/detours/src/disolarm.cpp"
 "${ANALYZER_ROOT}/third_party/detours/src/disolarm64.cpp"
)
set_target_properties(detours_static_x86 PROPERTIES CXX_STANDARD 14 CXX_STANDARD_REQUIRED OFF MSVC_RUNTIME_LIBRARY "MultiThreaded")
target_include_directories(detours_static_x86 PUBLIC "${ANALYZER_ROOT}/third_party/detours/src")
target_compile_definitions(detours_static_x86 PRIVATE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0501)
target_compile_options(detours_static_x86 PRIVATE /W4 /Gy /Gm- /Zl /Od)

add_library(analyzer_m1_instrumentation_x86 SHARED
 "${ANALYZER_ROOT}/src/m1_instrumentation.cpp"
 "${ANALYZER_ROOT}/src/m1_instrumentation_x86.def"
)
set_target_properties(analyzer_m1_instrumentation_x86 PROPERTIES OUTPUT_NAME "analyzer-m1-instrumentation-x86" MSVC_RUNTIME_LIBRARY "MultiThreaded")
target_include_directories(analyzer_m1_instrumentation_x86 PRIVATE "${ANALYZER_ROOT}/src" "${ANALYZER_ROOT}/third_party/detours/src" "${M1_GENERATED_DIR}")
target_compile_definitions(analyzer_m1_instrumentation_x86 PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(analyzer_m1_instrumentation_x86 PRIVATE /W4 /utf-8 /permissive-)
target_link_libraries(analyzer_m1_instrumentation_x86 PRIVATE detours_static_x86)

add_executable(analyzer_m1_injector_x86 "${ANALYZER_ROOT}/src/m1_x86_injector.cpp")
set_target_properties(analyzer_m1_injector_x86 PROPERTIES OUTPUT_NAME "analyzer-m1-injector-x86" MSVC_RUNTIME_LIBRARY "MultiThreaded")
target_include_directories(analyzer_m1_injector_x86 PRIVATE "${ANALYZER_ROOT}/src" "${ANALYZER_ROOT}/third_party/detours/src" "${M1_GENERATED_DIR}")
target_compile_definitions(analyzer_m1_injector_x86 PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(analyzer_m1_injector_x86 PRIVATE /W4 /utf-8 /permissive-)
target_link_libraries(analyzer_m1_injector_x86 PRIVATE detours_static_x86)

if(EXISTS "${ANALYZER_ROOT}/tests/v06_oracle_fixture.cpp")
 add_executable(v06_oracle_x86 "${ANALYZER_ROOT}/tests/v06_oracle_fixture.cpp")
 target_compile_definitions(v06_oracle_x86 PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
 target_compile_options(v06_oracle_x86 PRIVATE /W4 /utf-8)
 target_link_libraries(v06_oracle_x86 PRIVATE advapi32)
endif()
