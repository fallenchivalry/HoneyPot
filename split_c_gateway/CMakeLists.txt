# Split C: gateway, NAT-style table, decoys, dashboard, attack simulation.
# Only this split touches sockets (via net_compat). Add new .cpp files below.
add_library(hp_gateway STATIC gateway.cpp)
target_include_directories(hp_gateway PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(hp_gateway PUBLIC hp_common)
if(WIN32)
  target_link_libraries(hp_gateway PUBLIC ws2_32)
endif()
hp_target_setup(hp_gateway)

add_executable(hp_gateway_tests tests/test_gateway.cpp)
target_link_libraries(hp_gateway_tests PRIVATE hp_gateway)
hp_target_setup(hp_gateway_tests)
add_test(NAME gateway COMMAND hp_gateway_tests)
