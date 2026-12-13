#pragma once
// Header parsers: Ethernet II (+802.1Q), IPv4, TCP, UDP, ICMP, and parse_frame()
// which chains them. The parser reports facts (including whether checksums match);
// deciding what to do about a bad checksum is policy and lives in PcapFileSource.
#include <cstddef>
#include <cstdint>

#include "common/types.h"
#include "parser/byte_reader.h"

namespace hp {
namespace wire {

constexpr std::uint16_t kEtherIpv4 = 0x0800;
constexpr std::uint16_t kEtherArp = 0x0806;
constexpr std::uint16_t kEtherVlan = 0x8100;

struct EthHeader {
    std::uint8_t dst[6] = {};
    std::uint8_t src[6] = {};
    std::uint16_t ethertype = 0;  // the inner type when a VLAN tag is present
    bool vlan = false;
    std::uint16_t vlan_id = 0;
};

struct Ipv4Header {
    bool addrs_valid = false;        // src/dst were readable (first 20 bytes present)
    bool tso_zero_len = false;       // total_len was 0 (segmentation offload): length taken from the capture
    const char* why = nullptr;       // reason parse_ipv4 failed
    std::uint8_t header_len = 0;     // bytes, including options
    std::uint16_t total_len = 0;
    std::uint16_t ident = 0;
    bool dont_fragment = false;
    bool more_fragments = false;
    std::uint16_t frag_offset = 0;   // in 8-byte units
    std::uint8_t ttl = 0;
    std::uint8_t protocol = 0;
    std::uint16_t checksum = 0;
    bool checksum_ok = false;
    Ipv4 src{};
    Ipv4 dst{};
};

struct TcpHeader {
    std::uint16_t sport = 0, dport = 0;
    std::uint32_t seq = 0, ack = 0;
    std::uint8_t header_len = 0;  // bytes
    std::uint8_t flags = 0;
    std::uint16_t window = 0, checksum = 0, urgent = 0;
};

struct UdpHeader {
    std::uint16_t sport = 0, dport = 0, length = 0, checksum = 0;
};

struct IcmpHeader {
    std::uint8_t type = 0, code = 0;
    std::uint16_t checksum = 0;
    std::uint32_t rest = 0;  // echo: identifier << 16 | sequence
};

// The packet quoted inside an ICMP error (RFC 792: original IP header + first 8 bytes of its
// payload). Lets the tracker tie "destination unreachable" back to the flow that caused it.
struct IcmpInner {
    bool valid = false;
    Proto proto = Proto::OTHER;
    Ipv4 src{};  // original sender (the party that receives the ICMP error)
    Ipv4 dst{};
    std::uint16_t sport = 0, dport = 0;
};

// Facts about the capture record that the frame alone cannot tell the parser.
struct CaptureInfo {
    bool truncated = false;  // record's captured length < original length (snaplen cut it)
};

// Each returns false on a truncated or invalid header. They consume the header
// (including options) from the reader.
bool parse_ethernet(ByteReader& r, EthHeader& out);
bool parse_ipv4(ByteReader& r, Ipv4Header& out);
bool parse_tcp(ByteReader& r, TcpHeader& out);
bool parse_udp(ByteReader& r, UdpHeader& out);
bool parse_icmp(ByteReader& r, IcmpHeader& out);
// Reads the quoted packet that follows an ICMP error header. Never fails the whole packet:
// an unusable quote just leaves out.valid false.
void parse_icmp_inner(ByteReader r, IcmpInner& out);

// RFC 1071 one's-complement checksum (returned complemented). Over a header that
// includes its own correct checksum field the result is 0.
std::uint16_t internet_checksum(const std::uint8_t* data, std::size_t len);
// Same, over a TCP/UDP segment plus the IPv4 pseudo-header.
std::uint16_t l4_checksum(Ipv4 src, Ipv4 dst, std::uint8_t protocol, const std::uint8_t* seg, std::size_t len);

enum class ParseStatus : std::uint8_t {
    OK,
    NOT_IPV4,   // a valid frame we do not turn into events (ARP, IPv6, ...)
    MALFORMED   // truncated or inconsistent headers
};

struct ParsedPacket {
    ParseStatus status = ParseStatus::MALFORMED;
    bool have_addrs = false;      // ip.src / ip.dst usable even when status is MALFORMED
    Ipv4Header ip;
    Proto proto = Proto::OTHER;
    bool l4_present = false;      // a TCP/UDP/ICMP header was parsed
    TcpHeader tcp;
    UdpHeader udp;
    IcmpHeader icmp;
    IcmpInner icmp_inner;         // set for ICMP type 3 (destination unreachable) when quotable
    std::uint16_t payload_len = 0;
    std::uint16_t payload_off = 0;  // L4 payload starts at data + payload_off (TCP/UDP/ICMP data)
    bool l4_checksum_ok = true;   // true when not verifiable (fragment, UDP checksum 0, truncated)
    bool snap_truncated = false;  // the capture cut the packet short; headers that fit were parsed
    const char* why = nullptr;    // MALFORMED: a short fixed reason, for diagnostics
};

// Real captures contain three things that look broken but are not, and are accepted here:
//   IPv4 total length 0 (TSO: the NIC fills it in after capture) -> length taken from the capture;
//   a first fragment whose UDP length covers the whole datagram;
//   a record cut short by the snaplen (cap.truncated) -> parse the headers that fit.
ParseStatus parse_frame(const std::uint8_t* data, std::size_t len, ParsedPacket& out, CaptureInfo cap = {});

}  // namespace wire
}  // namespace hp
