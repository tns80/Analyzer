find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(M1_GENERATED "${CMAKE_BINARY_DIR}/m1-generated")
execute_process(COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/tools/PrepareM1Build.py" "${CMAKE_SOURCE_DIR}" "${M1_GENERATED}" RESULT_VARIABLE m1_identity_result OUTPUT_VARIABLE m1_build_identity)
if(NOT m1_identity_result EQUAL 0)
 message(FATAL_ERROR "M1 pinned input verification failed")
endif()
if(DEFINED M1_DETOURS_LIB AND EXISTS "${M1_DETOURS_LIB}")
 set(M1_DETOURS_TARGET "${M1_DETOURS_LIB}")
else()
 add_library(detours_static STATIC
  third_party/detours/src/detours.cpp
  third_party/detours/src/modules.cpp
  third_party/detours/src/disasm.cpp
  third_party/detours/src/image.cpp
  third_party/detours/src/creatwth.cpp
  third_party/detours/src/disolx86.cpp
  third_party/detours/src/disolx64.cpp
  third_party/detours/src/disolia64.cpp
  third_party/detours/src/disolarm.cpp
  third_party/detours/src/disolarm64.cpp
 )
 set_target_properties(detours_static PROPERTIES CXX_STANDARD 14 CXX_STANDARD_REQUIRED OFF MSVC_RUNTIME_LIBRARY "MultiThreaded")
 target_include_directories(detours_static PUBLIC third_party/detours/src)
 target_compile_definitions(detours_static PRIVATE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0501)
 target_compile_options(detours_static PRIVATE /W4 /Gy /Gm- /Zl /Od)
 set(M1_DETOURS_TARGET detours_static)
endif()
add_library(analyzer_m1_instrumentation SHARED src/m1_instrumentation.cpp src/m1_instrumentation.def)
set_target_properties(analyzer_m1_instrumentation PROPERTIES OUTPUT_NAME "analyzer-m1-instrumentation" MSVC_RUNTIME_LIBRARY "MultiThreaded")
target_include_directories(analyzer_m1_instrumentation PRIVATE src third_party/detours/src "${M1_GENERATED}")
target_compile_definitions(analyzer_m1_instrumentation PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(analyzer_m1_instrumentation PRIVATE /W4 /utf-8 /permissive-)
target_link_libraries(analyzer_m1_instrumentation PRIVATE ${M1_DETOURS_TARGET})
add_custom_command(OUTPUT "${M1_GENERATED}/m1_dll_identity.h"
 COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/tools/SealM1Dll.py" "$<TARGET_FILE:analyzer_m1_instrumentation>" "${M1_GENERATED}/m1_dll_identity.h"
 DEPENDS analyzer_m1_instrumentation tools/SealM1Dll.py VERBATIM)
add_custom_target(m1_dll_identity DEPENDS "${M1_GENERATED}/m1_dll_identity.h")
add_library(analyzer_m1_run src/m1_run.cpp src/m1_run_cli.cpp)
configure_core(analyzer_m1_run)
target_include_directories(analyzer_m1_run PRIVATE third_party/detours/src "${M1_GENERATED}")
target_link_libraries(analyzer_m1_run PUBLIC analyzer_rev6_contract PRIVATE ${M1_DETOURS_TARGET})
add_dependencies(analyzer_m1_run m1_dll_identity)
target_link_libraries(analyzer PRIVATE analyzer_m1_run)
add_executable(m1_oracle_fixture tests/m1_oracle_fixture.cpp)
target_include_directories(m1_oracle_fixture PRIVATE third_party)
target_compile_definitions(m1_oracle_fixture PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(m1_oracle_fixture PRIVATE /W4 /utf-8)
option(ANALYZER_M1_COMPONENT_TESTS "Finite M1 component tests without injected targets" ON)
if(BUILD_TESTING AND ANALYZER_M1_COMPONENT_TESTS)
 add_executable(wp_c_profile_tests tests/wp_c_profile_tests.cpp)
 target_link_libraries(wp_c_profile_tests PRIVATE analyzer_m1_run)
 target_compile_definitions(wp_c_profile_tests PRIVATE ANALYZER_WPC_READONLY_BASIS="${CMAKE_SOURCE_DIR}/tests/data/wp_c_basis_report.json")
 add_test(NAME WP-C-PROFILE COMMAND wp_c_profile_tests)
 set_tests_properties(WP-C-PROFILE PROPERTIES TIMEOUT 30)
 add_executable(m1_component_tests tests/m1_component_tests.cpp)
 target_link_libraries(m1_component_tests PRIVATE analyzer_m1_run shell32)
 add_test(NAME M1-COMPONENT COMMAND m1_component_tests)
 set_tests_properties(M1-COMPONENT PROPERTIES TIMEOUT 30)
 add_executable(m1_prelaunch_tests tests/m1_prelaunch_tests.cpp)
 target_link_libraries(m1_prelaunch_tests PRIVATE analyzer_m1_run)
 target_include_directories(m1_prelaunch_tests PRIVATE "${M1_GENERATED}")
 target_compile_definitions(m1_prelaunch_tests PRIVATE ANALYZER_M1_PRELAUNCH_ROOT="${CMAKE_BINARY_DIR}/prelaunch-test-files")
 add_dependencies(m1_prelaunch_tests m1_dll_identity m1_oracle_fixture)
 add_test(NAME M1-PRELAUNCH COMMAND m1_prelaunch_tests)
 set_tests_properties(M1-PRELAUNCH PROPERTIES TIMEOUT 30)
endif()
