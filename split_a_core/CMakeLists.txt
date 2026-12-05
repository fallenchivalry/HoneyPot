# Split A: data structures (ds/) + detection engine (engine/). Pure C++17, no OS code.
# Add new .cpp files to the list below as you create them.
add_library(hp_core STATIC core.cpp)
target_include_directories(hp_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(hp_core PUBLIC hp_common)
hp_target_setup(hp_core)

add_executable(hp_core_tests tests/test_core.cpp)
target_link_libraries(hp_core_tests PRIVATE hp_core)
hp_target_setup(hp_core_tests)
add_test(NAME core COMMAND hp_core_tests)
