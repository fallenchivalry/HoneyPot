add_executable(hp_contract_test tests/contract_test.cpp)
target_link_libraries(hp_contract_test PRIVATE hp_common)
# The contract is always built warnings-as-errors.
hp_target_setup(hp_contract_test WERROR)
target_compile_definitions(hp_contract_test PRIVATE HP_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
add_test(NAME contract COMMAND hp_contract_test)
