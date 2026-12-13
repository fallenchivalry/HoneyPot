#pragma once
// ARP for IPv4 over Ethernet (RFC 826): 28 bytes after the Ethernet header. Other hardware or
// protocol types are rejected (the project captures Ethernet/IPv4 only).
#include <cstdint>

#include "common/types.h"
#include "parser/byte_reader.h"

namespace hp {
namespace wire {

struct ArpPacket {
    std::uint16_t op = 0;  // 1 request, 2 reply
    std::uint8_t sender_mac[6] = {};
    Ipv4 sender_ip{};
    std::uint8_t target_mac[6] = {};
    Ipv4 target_ip{};
    bool is_request() const { return op == 1; }
    bool is_reply() const { return op == 2; }
    // Gratuitous ARP: a host announcing its own address (sender IP == target IP).
    bool is_gratuitous() const { return sender_ip == target_ip; }
};

inline bool parse_arp(ByteReader& r, ArpPacket& out) {
    const std::uint16_t htype = r.be16(), ptype = r.be16();
    const std::uint8_t hlen = r.u8(), plen = r.u8();
    out.op = r.be16();
    r.bytes(out.sender_mac, 6);
    out.sender_ip.v = r.be32();
    r.bytes(out.target_mac, 6);
    out.target_ip.v = r.be32();
    return r.ok() && htype == 1 && ptype == 0x0800 && hlen == 6 && plen == 4 && (out.op == 1 || out.op == 2);
}

}  // namespace wire
}  // namespace hp
