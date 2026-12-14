# Split C: gateway, NAT-style table, decoys, dashboard, attack simulation.
# Only this split touches sockets (via net_compat). Add new .cpp files below.
add_library(hp_gateway STATIC
  gateway.cpp
  net_compat/net_compat.cpp
  nat/nat_table.cpp
  decoy/http_util.cpp
  decoy/http_decoy.cpp
  decoy/ftp_decoy.cpp
  decoy/banner_decoy.cpp
  decoy/real_service.cpp)
target_include_directories(hp_gateway PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(hp_gateway PUBLIC hp_common)
if(WIN32)
  target_link_libraries(hp_gateway PUBLIC ws2_32)
endif()
# Containers seam (README): with -DHP_OWN_DS=ON the NAT table runs on Split A's HashTable.
if(HP_OWN_DS AND TARGET hp_core AND EXISTS "${CMAKE_SOURCE_DIR}/split_a_core/ds/hash_table.h")
  target_link_libraries(hp_gateway PUBLIC hp_core)
  target_compile_definitions(hp_gateway PUBLIC HP_OWN_DS=1)
elseif(HP_OWN_DS)
  message(WARNING "HP_OWN_DS=ON but Split A's data structures are not built; Split C keeps std containers")
endif()
hp_target_setup(hp_gateway)

# Tests. gateway = real sockets on loopback, decoys = protocol logic on plain strings,
# nat = the table on its own.
add_executable(hp_gateway_tests tests/test_gateway.cpp)
target_link_libraries(hp_gateway_tests PRIVATE hp_gateway)
hp_target_setup(hp_gateway_tests)
add_test(NAME gateway COMMAND hp_gateway_tests)

add_executable(hp_gateway_decoy_tests tests/test_decoys.cpp)
target_link_libraries(hp_gateway_decoy_tests PRIVATE hp_gateway)
hp_target_setup(hp_gateway_decoy_tests)
add_test(NAME gateway_decoys COMMAND hp_gateway_decoy_tests)

add_executable(hp_gateway_nat_tests tests/test_nat.cpp)
target_link_libraries(hp_gateway_nat_tests PRIVATE hp_gateway)
hp_target_setup(hp_gateway_nat_tests)
add_test(NAME gateway_nat COMMAND hp_gateway_nat_tests)

# End-to-end: starts hp_app --gateway on free ports, runs attack_sim against it, checks the log.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
  add_test(NAME gateway_e2e
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/attack_sim/e2e_check.py $<TARGET_FILE:hp_app>)
endif()
