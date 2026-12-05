#pragma once
// hp contract v1 -- FROZEN (see README).
#include <cstdint>

#include "common/types.h"

namespace hp {

enum class EventKind : std::uint8_t {
    PACKET = 0,        // from Split B (parsed wire packet)
    CONN_OPEN = 1,     // from Split C (connection accepted by the gateway)
    CONN_CLOSE = 2,    // from Split C
    AUTH_ATTEMPT = 3,  // from Split C decoys (credentials tried; always failed)
    PAYLOAD_HINT = 4   // from Split C decoys (e.g. suspicious HTTP path)
};

// Set by Split B's classifier; NONE everywhere else.
enum class ScanHint : std::uint8_t {
    NONE = 0,
    SYN_ONLY = 1,
    CONNECT = 2,
    FIN = 3,
    NULL_SCAN = 4,
    XMAS = 5,
    ACK = 6,
    UDP_PROBE = 7,
    ICMP_SWEEP = 8,
    MALFORMED = 9
};

namespace tcpflag {
constexpr std::uint8_t FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10, URG = 0x20;
}

// One normalized observation. Layout is checked by the contract test (40 bytes).
struct Event {
    TimeUs ts = 0;
    EventKind kind = EventKind::PACKET;
    Proto proto = Proto::OTHER;
    Ipv4 src{};
    Ipv4 dst{};
    std::uint16_t sport = 0;
    std::uint16_t dport = 0;
    std::uint8_t tcp_flags = 0;
    std::uint16_t length = 0;
    ScanHint hint = ScanHint::NONE;
    std::uint32_t aux = 0;  // kind-specific, e.g. auth attempt number
};

}  // namespace hp
