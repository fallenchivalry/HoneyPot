# Split B: packet parsing, pcap files, TCP tracking, trace generation.
# File I/O only -- no sockets, no OS network headers. Add new .cpp files below.
add_library(hp_wire STATIC wire.cpp)
target_include_directories(hp_wire PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(hp_wire PUBLIC hp_common)
hp_target_setup(hp_wire)

add_executable(hp_wire_tests tests/test_wire.cpp)
target_link_libraries(hp_wire_tests PRIVATE hp_wire)
hp_target_setup(hp_wire_tests)
add_test(NAME wire COMMAND hp_wire_tests)
