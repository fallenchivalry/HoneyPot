# Split B: packet parsing, pcap files, TCP tracking, trace generation.
# File I/O only -- no sockets, no OS network headers. Add new .cpp files below.
add_library(hp_wire STATIC
  wire.cpp
  parser/packet.cpp
  parser/dns.cpp
  pcap/pcap_io.cpp
  pcap/pcap_source.cpp
  tracegen/tracegen.cpp)
target_include_directories(hp_wire PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(hp_wire PUBLIC hp_common)

# Containers seam (README): with -DHP_OWN_DS=ON the flow tracker runs on Split A's HashTable and
# MinHeap. PUBLIC, so everything that includes pcap_source.h sees the same tracker type.
if(HP_OWN_DS AND TARGET hp_core AND EXISTS "${CMAKE_SOURCE_DIR}/split_a_core/ds/min_heap.h")
  target_link_libraries(hp_wire PUBLIC hp_core)
  target_compile_definitions(hp_wire PUBLIC HP_OWN_DS=1)
elseif(HP_OWN_DS)
  message(WARNING "HP_OWN_DS=ON but Split A's data structures are not built; Split B keeps std containers")
endif()
hp_target_setup(hp_wire)

add_executable(hp_wire_tests tests/test_wire.cpp)
target_link_libraries(hp_wire_tests PRIVATE hp_wire)
hp_target_setup(hp_wire_tests)
add_test(NAME wire COMMAND hp_wire_tests)

add_executable(hp_tracker_tests tests/test_tracker.cpp)
target_link_libraries(hp_tracker_tests PRIVATE hp_wire)
hp_target_setup(hp_tracker_tests)
add_test(NAME tracker COMMAND hp_tracker_tests)

add_executable(hp_protocol_tests tests/test_protocols.cpp)
target_link_libraries(hp_protocol_tests PRIVATE hp_wire)
hp_target_setup(hp_protocol_tests)
add_test(NAME protocols COMMAND hp_protocol_tests)

# Command-line tools (built into build/bin).
add_executable(hp_tracegen tools/tracegen_main.cpp)
target_link_libraries(hp_tracegen PRIVATE hp_wire)
hp_target_setup(hp_tracegen)

add_executable(hp_pcap_stats tools/pcap_stats.cpp)
target_link_libraries(hp_pcap_stats PRIVATE hp_wire)
hp_target_setup(hp_pcap_stats)

add_executable(hp_replay_eval tools/replay_eval.cpp)
target_link_libraries(hp_replay_eval PRIVATE hp_wire)
hp_target_setup(hp_replay_eval)

# With the real Split A engine present, replay through it instead of the mock detector. The
# placeholder hp_core of early drops has no engine header, so test for the header, not the target.
if(TARGET hp_core AND EXISTS "${CMAKE_SOURCE_DIR}/split_a_core/engine/engine.h")
  target_link_libraries(hp_replay_eval PRIVATE hp_core)
  target_compile_definitions(hp_replay_eval PRIVATE HP_HAVE_A=1)
  add_executable(hp_wire_engine_tests tests/test_engine_integration.cpp)
  target_link_libraries(hp_wire_engine_tests PRIVATE hp_wire hp_core)
  hp_target_setup(hp_wire_engine_tests)
  add_test(NAME wire_engine COMMAND hp_wire_engine_tests)
  # Proves the containers seam: tracker on hp::core structures == tracker on std ones. Runs whether
  # or not HP_OWN_DS is on, so the seam cannot rot unnoticed.
  add_executable(hp_wire_own_ds_tests tests/test_own_ds.cpp)
  target_link_libraries(hp_wire_own_ds_tests PRIVATE hp_wire hp_core)
  hp_target_setup(hp_wire_own_ds_tests)
  add_test(NAME wire_own_ds COMMAND hp_wire_own_ds_tests)
endif()

# Checkpoint-1 smoke test: generate a trace, replay it, ground-truth comparison must be perfect.
add_test(NAME wire_replay_eval
  COMMAND ${CMAKE_COMMAND}
    -DTRACEGEN=$<TARGET_FILE:hp_tracegen> -DEVAL=$<TARGET_FILE:hp_replay_eval>
    -DWORKDIR=${CMAKE_CURRENT_BINARY_DIR} -DCONFIG=${CMAKE_SOURCE_DIR}/config/honeypot.cfg
    -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/replay_eval_test.cmake)
