#pragma once
// ---------------------------------------------------------------------------
// hp contract v1 -- FROZEN. Changing this file needs approval from all three
// members and a version bump (see README, "Contract rules").
// ---------------------------------------------------------------------------
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace hp {

// Microseconds. Wall clock when live, SimClock / trace time when replaying.
using TimeUs = std::uint64_t;
constexpr TimeUs kUsPerSec = 1000000;

// IPv4 address in HOST byte order: 10.0.0.5 == 0x0A000005.
struct Ipv4 {
    std::uint32_t v = 0;
};
inline bool operator==(Ipv4 a, Ipv4 b) { return a.v == b.v; }
inline bool operator!=(Ipv4 a, Ipv4 b) { return a.v != b.v; }
inline bool operator<(Ipv4 a, Ipv4 b) { return a.v < b.v; }

struct Ipv4Hash {
    std::size_t operator()(Ipv4 a) const noexcept { return std::hash<std::uint32_t>{}(a.v); }
};

constexpr Ipv4 make_ipv4(unsigned a, unsigned b, unsigned c, unsigned d) {
    return Ipv4{static_cast<std::uint32_t>((a << 24) | (b << 16) | (c << 8) | d)};
}

inline std::string to_string(Ipv4 ip) {
    return std::to_string((ip.v >> 24) & 0xFF) + "." + std::to_string((ip.v >> 16) & 0xFF) + "." +
           std::to_string((ip.v >> 8) & 0xFF) + "." + std::to_string(ip.v & 0xFF);
}

enum class Proto : std::uint8_t { OTHER = 0, ICMP = 1, TCP = 6, UDP = 17 };

}  // namespace hp
