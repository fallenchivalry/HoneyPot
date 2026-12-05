#pragma once
// Split B: Wire. Namespace hp::wire. PcapFileSource implements IEventSource.
namespace hp {
namespace wire {

const char* version();

// TODO(B): parser/byte_reader.h, parser/{ethernet,arp,ipv4,tcp,udp,icmp,dns}.h,
//          pcap/{reader,writer}.h, tcp_track/tracker.h (flow map as a template
//          parameter, default std-backed), tracegen/, tools/pcap_stats.cpp,
//          PcapFileSource : public IEventSource

}  // namespace wire
}  // namespace hp
