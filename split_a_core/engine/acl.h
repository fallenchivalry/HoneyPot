#pragma once
// Split A: CIDR parsing for the allow / block lists. Namespace hp::core.
//
// Config keys (core.*): core.acl_allow and core.acl_block, comma-separated
// lists such as "10.0.0.0/24, 192.168.1.5". A bare address means /32. Host bits
// beyond the prefix length are ignored (10.1.2.77/24 == 10.1.2.0/24).
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace hp {
namespace core {

struct AclEntry {
    std::uint32_t prefix = 0;  // host byte order, as Ipv4::v
    unsigned len = 32;         // 0..32
};

namespace detail {
// Strict decimal parse of s[b, e): digits only, 1..max_digits long, value <= max_value.
inline bool parse_uint(const std::string& s, std::size_t b, std::size_t e, std::size_t max_digits,
                       unsigned max_value, unsigned& out) {
    if (b >= e || e - b > max_digits) return false;
    unsigned v = 0;
    for (std::size_t i = b; i < e; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10 + static_cast<unsigned>(s[i] - '0');
    }
    if (v > max_value) return false;
    out = v;
    return true;
}
}  // namespace detail

// "a.b.c.d" or "a.b.c.d/len". Returns false (and leaves `out` unchanged) on any
// malformed input: wrong number of octets, octet > 255, length > 32, junk.
inline bool parse_cidr(const std::string& text, AclEntry& out) {
    std::size_t b = text.find_first_not_of(" \t");
    if (b == std::string::npos) return false;
    std::size_t e = text.find_last_not_of(" \t") + 1;
    const std::size_t slash = text.find('/', b);
    const std::size_t addr_end = (slash == std::string::npos || slash >= e) ? e : slash;

    std::uint32_t addr = 0;
    std::size_t pos = b;
    for (int octet = 0; octet < 4; ++octet) {
        const std::size_t dot = (octet < 3) ? text.find('.', pos) : addr_end;
        if (dot == std::string::npos || dot > addr_end) return false;
        unsigned v = 0;
        if (!detail::parse_uint(text, pos, dot, 3, 255, v)) return false;
        addr = (addr << 8) | v;
        pos = dot + 1;
    }
    unsigned len = 32;
    if (addr_end != e && !detail::parse_uint(text, addr_end + 1, e, 2, 32, len)) return false;
    out.prefix = addr;
    out.len = len;
    return true;
}

// Parses a comma-separated list. Malformed entries are skipped (never fatal) and,
// if `rejected` is given, appended to it verbatim so the caller can report them.
inline std::vector<AclEntry> parse_acl_list(const std::string& text,
                                            std::vector<std::string>* rejected = nullptr) {
    std::vector<AclEntry> out;
    std::size_t start = 0;
    while (start <= text.size()) {
        std::size_t comma = text.find(',', start);
        if (comma == std::string::npos) comma = text.size();
        const std::string tok = text.substr(start, comma - start);
        if (tok.find_first_not_of(" \t") != std::string::npos) {
            AclEntry entry;
            if (parse_cidr(tok, entry)) {
                out.push_back(entry);
            } else if (rejected != nullptr) {
                const std::size_t b = tok.find_first_not_of(" \t"), e = tok.find_last_not_of(" \t");
                rejected->push_back(tok.substr(b, e - b + 1));
            }
        }
        start = comma + 1;
    }
    return out;
}

}  // namespace core
}  // namespace hp
