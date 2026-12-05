add_executable(spike_loopback_alias loopback_alias.cpp)
hp_target_setup(spike_loopback_alias NO_WERROR)
if(WIN32)
  target_link_libraries(spike_loopback_alias PRIVATE ws2_32)
endif()

add_executable(spike_pcap_header pcap_header.cpp)
hp_target_setup(spike_pcap_header NO_WERROR)
