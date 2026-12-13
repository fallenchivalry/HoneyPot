// DNS, ARP, UDP and ICMP parsing against golden bytes computed independently in Python
// (struct.pack and an RFC 1071 checksum), plus hostile-input tests.
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "common/hp_test.h"
#include "parser/arp.h"
#include "parser/dns.h"
#include "parser/packet.h"

using namespace hp;
using namespace hp::wire;

namespace {
const std::uint8_t kDnsQuery[] = {0xbe, 0xef, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01};  // 33 bytes
const std::uint8_t kDnsResponse[] = {0xbe, 0xef, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x5d, 0xb8, 0xd8, 0x22};  // 49 bytes
const std::uint8_t kDnsNx[] = {0x12, 0x34, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x6e, 0x6f, 0x70, 0x65, 0x07, 0x69, 0x6e, 0x76, 0x61, 0x6c, 0x69, 0x64, 0x00, 0x00, 0x01, 0x00, 0x01};  // 30 bytes
const std::uint8_t kArpRequest[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x0a, 0x00, 0x00, 0x05, 0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x02, 0x00, 0x0a, 0x00, 0x00, 0x05, 0x0a, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x01};  // 42 bytes
const std::uint8_t kGoldenUdp[] = {0x02, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x02, 0x00, 0x0a, 0x00, 0x00, 0x05, 0x08, 0x00, 0x45, 0x00, 0x00, 0x20, 0x01, 0x01, 0x40, 0x00, 0x40, 0x11, 0x25, 0xc7, 0x0a, 0x00, 0x00, 0x05, 0x0a, 0x00, 0x00, 0x01, 0x14, 0xe9, 0x00, 0x35, 0x00, 0x0c, 0x11, 0xec, 0x61, 0x62, 0x63, 0x64};  // 46 bytes
const std::uint8_t kGoldenIcmp[] = {0x02, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x02, 0x00, 0x0a, 0x00, 0x00, 0x05, 0x08, 0x00, 0x45, 0x00, 0x00, 0x20, 0x02, 0x02, 0x40, 0x00, 0x40, 0x01, 0x24, 0xd6, 0x0a, 0x00, 0x00, 0x05, 0x0a, 0x00, 0x00, 0x01, 0x08, 0x00, 0xd6, 0xe5, 0x42, 0x42, 0x00, 0x07, 0x70, 0x69, 0x6e, 0x67};  // 46 bytes

std::vector<std::uint8_t> vec(const std::uint8_t* p, std::size_t n) { return std::vector<std::uint8_t>(p, p + n); }
const Ipv4 kA = make_ipv4(10, 0, 0, 5), kB = make_ipv4(10, 0, 0, 1);

}  // namespace

// ---- UDP and ICMP goldens (the MVP's remaining per-header goldens) -----------------------------

HP_TEST(golden_udp_frame) {
    ParsedPacket p;
    HP_CHECK(parse_frame(kGoldenUdp, sizeof kGoldenUdp, p) == ParseStatus::OK);
    HP_CHECK(p.proto == Proto::UDP);
    HP_CHECK(p.ip.src == kA && p.ip.dst == kB);
    HP_CHECK_EQ(p.ip.ident, 0x0101);
    HP_CHECK(p.ip.checksum_ok);
    HP_CHECK_EQ(p.udp.sport, 5353);
    HP_CHECK_EQ(p.udp.dport, 53);
    HP_CHECK_EQ(p.udp.length, 12);
    HP_CHECK(p.l4_checksum_ok);
    HP_CHECK_EQ(p.payload_len, 4);
    HP_CHECK(std::memcmp(kGoldenUdp + p.payload_off, "abcd", 4) == 0);
    std::vector<std::uint8_t> bad = vec(kGoldenUdp, sizeof kGoldenUdp);
    bad[bad.size() - 1] ^= 1;  // payload bit flip: the UDP checksum must notice
    HP_CHECK(parse_frame(bad.data(), bad.size(), p) == ParseStatus::OK);
    HP_CHECK(!p.l4_checksum_ok);
}

HP_TEST(golden_icmp_echo_frame) {
    ParsedPacket p;
    HP_CHECK(parse_frame(kGoldenIcmp, sizeof kGoldenIcmp, p) == ParseStatus::OK);
    HP_CHECK(p.proto == Proto::ICMP);
    HP_CHECK_EQ(p.icmp.type, 8);
    HP_CHECK_EQ(p.icmp.code, 0);
    HP_CHECK_EQ(p.icmp.rest, 0x42420007u);  // identifier << 16 | sequence
    HP_CHECK(p.l4_checksum_ok);
    HP_CHECK_EQ(p.payload_len, 4);
    HP_CHECK(std::memcmp(kGoldenIcmp + p.payload_off, "ping", 4) == 0);
    for (std::size_t n = 0; n < sizeof kGoldenUdp; ++n) HP_CHECK(parse_frame(kGoldenUdp, n, p) != ParseStatus::OK);
    for (std::size_t n = 0; n < sizeof kGoldenIcmp; ++n) HP_CHECK(parse_frame(kGoldenIcmp, n, p) != ParseStatus::OK);
}

// ---- DNS ---------------------------------------------------------------------------------------

HP_TEST(dns_query_golden) {
    DnsMessage m;
    HP_CHECK(parse_dns(kDnsQuery, sizeof kDnsQuery, m));
    HP_CHECK_EQ(m.id, 0xbeef);
    HP_CHECK(!m.is_response);
    HP_CHECK_EQ(m.qdcount, 1);
    HP_CHECK_EQ(m.questions.size(), 1u);
    HP_CHECK(m.questions[0].name == "www.example.com");
    HP_CHECK_EQ(m.questions[0].qtype, kDnsTypeA);
    HP_CHECK_EQ(m.questions[0].qclass, 1);
    HP_CHECK(m.answers.empty());
}

HP_TEST(dns_response_with_compression_golden) {
    DnsMessage m;
    HP_CHECK(parse_dns(kDnsResponse, sizeof kDnsResponse, m));
    HP_CHECK(m.is_response);
    HP_CHECK_EQ(m.rcode, 0);
    HP_CHECK_EQ(m.answers.size(), 1u);
    HP_CHECK(m.answers[0].name == "www.example.com");  // via the pointer to offset 12
    HP_CHECK_EQ(m.answers[0].ttl, 3600u);
    HP_CHECK(m.answers[0].has_ipv4);
    HP_CHECK(m.answers[0].ipv4 == make_ipv4(93, 184, 216, 34));
}

HP_TEST(dns_nxdomain_golden) {
    DnsMessage m;
    HP_CHECK(parse_dns(kDnsNx, sizeof kDnsNx, m));
    HP_CHECK(m.is_response);
    HP_CHECK_EQ(m.rcode, kDnsNxDomain);
    HP_CHECK(m.questions[0].name == "nope.invalid");
    HP_CHECK(m.answers.empty());
}

HP_TEST(dns_hostile_names_fail_cleanly) {
    std::string name;
    std::size_t next = 0;
    // A pointer to itself: would loop forever without the jump limit.
    const std::uint8_t self[] = {0xc0, 0x00};
    HP_CHECK(!read_dns_name(self, sizeof self, 0, name, next));
    // Two pointers to each other.
    const std::uint8_t pingpong[] = {0xc0, 0x02, 0xc0, 0x00};
    HP_CHECK(!read_dns_name(pingpong, sizeof pingpong, 0, name, next));
    // A pointer past the end of the message.
    const std::uint8_t far[] = {0xc0, 0x40};
    HP_CHECK(!read_dns_name(far, sizeof far, 0, name, next));
    // Reserved label type 0x40: a 64-byte "label" that fits in the buffer, so only the type check
    // (labels are at most 63 bytes) can reject it.
    std::vector<std::uint8_t> reserved(1, 0x40);
    reserved.insert(reserved.end(), 64, 'a');
    reserved.push_back(0);
    HP_CHECK(!read_dns_name(reserved.data(), reserved.size(), 0, name, next));
    // A label claiming more bytes than exist.
    const std::uint8_t longlab[] = {10, 'a', 'b', 0};
    HP_CHECK(!read_dns_name(longlab, sizeof longlab, 0, name, next));
    // A name longer than 255 bytes (5 labels of 63).
    std::vector<std::uint8_t> big;
    for (int i = 0; i < 5; ++i) {
        big.push_back(63);
        big.insert(big.end(), 63, 'x');
    }
    big.push_back(0);
    HP_CHECK(!read_dns_name(big.data(), big.size(), 0, name, next));
    // Four labels of 63 (255 bytes on the wire with the terminator) is the legal maximum... minus one byte.
    std::vector<std::uint8_t> max;
    for (int i = 0; i < 3; ++i) {
        max.push_back(63);
        max.insert(max.end(), 63, 'y');
    }
    max.push_back(61);
    max.insert(max.end(), 61, 'z');
    max.push_back(0);  // 3*64 + 62 + 1 = 255 bytes
    HP_CHECK(read_dns_name(max.data(), max.size(), 0, name, next));
    HP_CHECK_EQ(name.size(), 253u);
    HP_CHECK_EQ(next, max.size());
}

HP_TEST(dns_lying_counts_and_truncation_fail_cleanly) {
    std::vector<std::uint8_t> q = vec(kDnsQuery, sizeof kDnsQuery);
    q[5] = 2;  // claims two questions, holds one
    DnsMessage m;
    HP_CHECK(!parse_dns(q.data(), q.size(), m));
    q[4] = 0xff;  // 65282 questions: rejected before any work
    HP_CHECK(!parse_dns(q.data(), q.size(), m));
    std::vector<std::uint8_t> r = vec(kDnsResponse, sizeof kDnsResponse);
    r[7] = 9;  // claims nine answers, holds one
    HP_CHECK(!parse_dns(r.data(), r.size(), m));
    for (std::size_t n = 0; n < sizeof kDnsResponse; ++n) HP_CHECK(!parse_dns(kDnsResponse, n, m));
    for (std::size_t n = 0; n < sizeof kDnsQuery; ++n) HP_CHECK(!parse_dns(kDnsQuery, n, m));
}

HP_TEST(dns_fuzz_never_crashes) {
    std::uint32_t s = 99;
    auto rnd = [&s]() { s ^= s << 13; s ^= s >> 17; s ^= s << 5; return s; };
    int parsed = 0;
    for (int i = 0; i < 40000; ++i) {
        std::vector<std::uint8_t> b = vec(kDnsResponse, sizeof kDnsResponse);
        const int k = 1 + static_cast<int>(rnd() % 4);
        for (int j = 0; j < k; ++j) b[rnd() % b.size()] = static_cast<std::uint8_t>(rnd());
        if (rnd() % 5 == 0) b.resize(rnd() % b.size());
        DnsMessage m;
        parsed += parse_dns(b.data(), b.size(), m);
    }
    HP_CHECK(parsed > 0);  // many mutations hit harmless bytes; the main check is ASan/UBSan
}

// ---- ARP ---------------------------------------------------------------------------------------

HP_TEST(arp_request_golden) {
    ByteReader r(kArpRequest, sizeof kArpRequest);
    EthHeader eth;
    HP_CHECK(parse_ethernet(r, eth));
    HP_CHECK_EQ(eth.ethertype, kEtherArp);
    ArpPacket a;
    HP_CHECK(parse_arp(r, a));
    HP_CHECK(a.is_request());
    HP_CHECK(a.sender_ip == kA);
    HP_CHECK(a.target_ip == kB);
    HP_CHECK_EQ(a.sender_mac[5], 5);
    HP_CHECK(!a.is_gratuitous());
    ParsedPacket p;
    HP_CHECK(parse_frame(kArpRequest, sizeof kArpRequest, p) == ParseStatus::NOT_IPV4);  // never an event
}

HP_TEST(arp_rejects_other_types_and_truncation) {
    std::vector<std::uint8_t> v = vec(kArpRequest, sizeof kArpRequest);
    v[14 + 3] = 0xdd;  // ptype 0x86dd (IPv6) is not handled
    ByteReader r(v.data(), v.size());
    EthHeader eth;
    parse_ethernet(r, eth);
    ArpPacket a;
    HP_CHECK(!parse_arp(r, a));
    std::vector<std::uint8_t> op = vec(kArpRequest, sizeof kArpRequest);
    op[14 + 7] = 9;  // opcode 9
    ByteReader r2(op.data(), op.size());
    parse_ethernet(r2, eth);
    HP_CHECK(!parse_arp(r2, a));
    for (std::size_t n = 14; n < sizeof kArpRequest; ++n) {
        ByteReader rt(kArpRequest, n);
        parse_ethernet(rt, eth);
        HP_CHECK(!parse_arp(rt, a));
    }
    std::vector<std::uint8_t> g = vec(kArpRequest, sizeof kArpRequest);
    for (int i = 0; i < 4; ++i) g[14 + 24 + i] = g[14 + 14 + i];  // target IP = sender IP
    ByteReader r3(g.data(), g.size());
    parse_ethernet(r3, eth);
    HP_CHECK(parse_arp(r3, a) && a.is_gratuitous());
}

HP_TEST_MAIN()
