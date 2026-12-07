add_executable(wp_a_rev6_tests ../rev6_contract_tests.cpp)
target_link_libraries(wp_a_rev6_tests PRIVATE analyzer_rev6_contract)
target_compile_definitions(wp_a_rev6_tests PRIVATE
 ANALYZER_SOURCE_ROOT="${CMAKE_SOURCE_DIR}"
 ANALYZER_REV6_CASE_ROOT="${CMAKE_BINARY_DIR}/models")
add_test(NAME WP-A-REV6-CONTRACT COMMAND wp_a_rev6_tests --reporters=junit --out=${CMAKE_BINARY_DIR}/component-results.xml)
set_tests_properties(WP-A-REV6-CONTRACT PROPERTIES TIMEOUT 60)
