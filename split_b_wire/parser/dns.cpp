#include "parser/dns.h"

#include "parser/byte_reader.h"

namespace hp {
namespace wire {

bool read_dns_name(const std::uint8_t* msg, std::size_t len, std::size_t pos, std::string& name, std::size_t& next) {
    name.clear();
    std::size_t total = 0;  // wire length of the name, labels + length bytes, capped at 255
    int jumps = 0;
    bool jumped = false;
    for (;;) {
        if (pos >= len) return false;
        const std::uint8_t b = msg[pos];
        if ((b & 0xC0) == 0xC0) {  // compression pointer: 14-bit offset from the message start
            if (pos + 1 >= len) return false;
            const std::size_t target = (static_cast<std::size_t>(b & 0x3F) << 8) | msg[pos + 1];
            if (!jumped) next = pos + 2;
            jumped = true;
            if (++jumps > 16 || target >= len) return false;
            pos = target;
            continue;
        }
        if ((b & 0xC0) != 0) return false;  // 0x40 / 0x80 label types are obsolete or reserved
        if (b == 0) {
            if (!jumped) next = pos + 1;
            return true;
        }
        // b is 1..63 here.
        if (len - pos - 1 < b) return false;
        total += 1u + b;
        if (total > 254) return false;  // + the final zero byte = 255
        if (!name.empty()) name.push_back('.');
        name.append(reinterpret_cast<const char*>(msg + pos + 1), b);
        pos += 1u + b;
    }
}

bool parse_dns(const std::uint8_t* msg, std::size_t len, DnsMessage& out) {
    out = DnsMessage{};
    ByteReader r(msg, len);
    out.id = r.be16();
    const std::uint16_t flags = r.be16();
    out.qdcount = r.be16();
    out.ancount = r.be16();
    out.nscount = r.be16();
    out.arcount = r.be16();
    if (!r.ok()) return false;
    out.is_response = (flags & 0x8000) != 0;
    out.opcode = static_cast<std::uint8_t>((flags >> 11) & 0x0F);
    out.truncated = (flags & 0x0200) != 0;
    out.rcode = static_cast<std::uint8_t>(flags & 0x0F);
    if (out.qdcount > kMaxDnsQuestions) return false;  // real messages ask one question

    std::size_t pos = 12;
    for (std::uint16_t i = 0; i < out.qdcount; ++i) {
        DnsQuestion q;
        std::size_t next = 0;
        if (!read_dns_name(msg, len, pos, q.name, next)) return false;
        ByteReader f(msg + next, len - next);
        q.qtype = f.be16();
        q.qclass = f.be16();
        if (!f.ok()) return false;
        pos = next + 4;
        out.questions.push_back(std::move(q));
    }
    const std::size_t want = out.ancount < kMaxDnsAnswers ? out.ancount : kMaxDnsAnswers;
    for (std::size_t i = 0; i < want; ++i) {
        DnsAnswer a;
        std::size_t next = 0;
        if (!read_dns_name(msg, len, pos, a.name, next)) return false;
        ByteReader f(msg + next, len - next);
        a.type = f.be16();
        a.rclass = f.be16();
        a.ttl = f.be32();
        const std::uint16_t rdlen = f.be16();
        if (!f.ok() || f.remaining() < rdlen) return false;
        if (a.type == kDnsTypeA && a.rclass == 1 && rdlen == 4) {
            a.has_ipv4 = true;
            ByteReader ip(msg + next + 10, 4);
            a.ipv4.v = ip.be32();
        }
        pos = next + 10 + rdlen;
        out.answers.push_back(std::move(a));
    }
    return true;  // authority and additional sections are not needed and not read
}

}  // namespace wire
}  // namespace hp
