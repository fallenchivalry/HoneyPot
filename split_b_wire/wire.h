#pragma once
// Split B: Wire. Namespace hp::wire. PcapFileSource implements IEventSource.
//
// Public headers (include path is split_b_wire/):
//   parser/byte_reader.h   bounds-checked ByteReader
//   parser/packet.h        Ethernet/802.1Q/IPv4/TCP/UDP/ICMP parsers, parse_frame(), checksums
//   parser/dns.h, arp.h    DNS (compressed names, hostile-input safe) and ARP parsers
//   parser/ftp.h           FTP login watcher: 530 to a PASS -> AUTH_ATTEMPT (contract item 7)
//   pcap/pcap_io.h         PcapReader / PcapWriter (classic pcap)
//   pcap/pcap_source.h     PcapFileSource, SourceOptions, SourceStats
//   tcp_track/tracker.h    FlowTracker<Table, Heap>: flow state, both SYN modes, CONNECT/ACK/UDP_PROBE
//   tcp_track/classify.h   classify_tcp_flags() (stateless FIN/NULL/XMAS/SYN)
//   tcp_track/core_ds.h    the HP_OWN_DS seam: FlowTracker on hp::core::HashTable + MinHeap
//   tracegen/tracegen.h    packet builders, TraceBuilder, make_mvp_trace(), make_compare_trace()
// Tools: hp_tracegen, hp_replay_eval, hp_pcap_stats.
//
// Status: MVP and Target tiers complete. Stretch (not started): live capture, pcapng, fragment
// reassembly, ARP-spoof and DNS-tunnel heuristics, IPv6.
namespace hp {
namespace wire {

const char* version();

// TODO(B, Target tier): parser/{arp,dns}.h (pcap_stats counts them by ethertype only). Done:
//          tools/pcap_stats.cpp, FIN/NULL/XMAS scenarios in
//          the compare trace. Seam: FlowTracker<hp::core::HashTable adapter> once Split A lands.

}  // namespace wire
}  // namespace hp
