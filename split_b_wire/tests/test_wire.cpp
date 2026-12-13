#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "common/config.h"
#include "common/hp_test.h"
#include "common/mocks/threshold_detector.h"
#include "parser/byte_reader.h"
#include "parser/packet.h"
#include "pcap/pcap_io.h"
#include "pcap/pcap_source.h"
#include "tracegen/tracegen.h"
#include "wire.h"

using namespace hp;
using namespace hp::wire;

namespace {

// Independently computed (Python) frame: 10.0.0.5:40000 -> 10.0.0.1:80, SYN, seq 0x01020304,
// MSS option, no Ethernet padding. 14 + 20 + 24 = 58 bytes.
const std::uint8_t kGoldenSyn[] = {
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x05, 0x08, 0x00, 0x45, 0x00, 0x00, 0x2c,
    0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x14, 0x93, 0x0a, 0x00, 0x00, 0x05, 0x0a, 0x00, 0x00, 0x01, 0x9c, 0x40,
    0x00, 0x50, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x60, 0x02, 0xfa, 0xf0, 0xe8, 0x99, 0x00, 0x00,
    0x02, 0x04, 0x05, 0xb4};
const std::size_t kGoldenLen = sizeof kGoldenSyn;

std::vector<std::uint8_t> golden() { return std::vector<std::uint8_t>(kGoldenSyn, kGoldenSyn + kGoldenLen); }

std::string pcap_bytes(const std::vector<TracePacket>& pk, bool nano = false, bool big = false) {
    std::ostringstream os;
    PcapWriter w(os, nano, big);
    for (const TracePacket& p : pk) w.write(p.ts, p.data);
    return os.str();
}

PcapReader reader_from(const std::string& bytes) {
    PcapReader r;
    r.open_stream(std::make_unique<std::istringstream>(bytes));
    return r;
}

std::vector<Event> replay(const std::string& bytes, SourceOptions opt = {}, SourceStats* stats = nullptr) {
    PcapFileSource src(reader_from(bytes), opt);
    std::vector<Event> out;
    Event e;
    while (src.next(e)) out.push_back(e);
    if (stats) *stats = src.stats();
    return out;
}

const Ipv4 kA = make_ipv4(10, 0, 0, 5), kB = make_ipv4(10, 0, 0, 1);

}  // namespace

// ---- ByteReader ---------------------------------------------------------------

HP_TEST(byte_reader_endianness_and_sticky_failure) {
    const std::uint8_t d[] = {0x12, 0x34, 0x56, 0x78, 0x9a};
    ByteReader r(d, sizeof d);
    HP_CHECK_EQ(r.be16(), 0x1234);
    HP_CHECK_EQ(r.le16(), 0x7856);
    HP_CHECK(r.ok());
    HP_CHECK_EQ(r.u8(), 0x9a);
    HP_CHECK_EQ(r.remaining(), 0u);
    HP_CHECK_EQ(r.be32(), 0u);  // past the end: 0 and a sticky error
    HP_CHECK(!r.ok());
    HP_CHECK_EQ(r.u8(), 0);     // still failed, still safe
    ByteReader r2(d, 4);
    HP_CHECK_EQ(r2.be32(), 0x12345678u);
    ByteReader r3(d, 4);
    HP_CHECK_EQ(r3.le32(), 0x78563412u);
}

HP_TEST(byte_reader_hostile_lengths_and_sub) {
    const std::uint8_t d[] = {1, 2, 3, 4};
    ByteReader r(d, sizeof d);
    HP_CHECK(!r.skip(static_cast<std::size_t>(-1)));  // would overflow a naive pos+k check
    HP_CHECK(!r.ok());
    ByteReader a(d, sizeof d);
    ByteReader s = a.sub(2);
    HP_CHECK_EQ(s.remaining(), 2u);
    HP_CHECK_EQ(a.remaining(), 2u);
    HP_CHECK_EQ(s.be16(), 0x0102);
    HP_CHECK(!s.sub(1).ok());
    ByteReader e(nullptr, 0);
    HP_CHECK_EQ(e.u8(), 0);
    HP_CHECK(!e.ok());
}

// ---- checksums ----------------------------------------------------------------

HP_TEST(checksum_known_vector) {
    // Well-known IPv4 header example; the stored checksum is 0xb861.
    const std::uint8_t h[] = {0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
                              0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7};
    HP_CHECK_EQ(internet_checksum(h, sizeof h), 0);
    std::uint8_t z[sizeof h];
    std::memcpy(z, h, sizeof h);
    z[10] = z[11] = 0;
    HP_CHECK_EQ(internet_checksum(z, sizeof z), 0xb861);
    const std::uint8_t odd[] = {0x01, 0x02, 0x03};  // odd length: trailing byte padded with zero
    HP_CHECK_EQ(internet_checksum(odd, 3), static_cast<std::uint16_t>(~(0x0102 + 0x0300) & 0xFFFF));
}

// ---- parser: golden bytes ------------------------------------------------------

HP_TEST(parse_golden_tcp_syn) {
    ParsedPacket p;
    HP_CHECK(parse_frame(kGoldenSyn, kGoldenLen, p) == ParseStatus::OK);
    HP_CHECK(p.have_addrs);
    HP_CHECK(p.ip.src == kA);
    HP_CHECK(p.ip.dst == kB);
    HP_CHECK_EQ(p.ip.header_len, 20);
    HP_CHECK_EQ(p.ip.total_len, 44);
    HP_CHECK(p.ip.dont_fragment);
    HP_CHECK(!p.ip.more_fragments);
    HP_CHECK_EQ(p.ip.ttl, 64);
    HP_CHECK(p.ip.checksum_ok);
    HP_CHECK(p.proto == Proto::TCP);
    HP_CHECK_EQ(p.tcp.sport, 40000);
    HP_CHECK_EQ(p.tcp.dport, 80);
    HP_CHECK_EQ(p.tcp.seq, 0x01020304u);
    HP_CHECK_EQ(p.tcp.header_len, 24);
    HP_CHECK_EQ(p.tcp.flags, tcpflag::SYN);
    HP_CHECK_EQ(p.payload_len, 0);
    HP_CHECK(p.l4_checksum_ok);
}

HP_TEST(parse_vlan_padding_arp_and_fragments) {
    // 802.1Q tag inserted after the MACs.
    std::vector<std::uint8_t> v(kGoldenSyn, kGoldenSyn + 12);
    v.insert(v.end(), {0x81, 0x00, 0x00, 0x2a, 0x08, 0x00});
    v.insert(v.end(), kGoldenSyn + 14, kGoldenSyn + kGoldenLen);
    ParsedPacket p;
    HP_CHECK(parse_frame(v.data(), v.size(), p) == ParseStatus::OK);
    HP_CHECK_EQ(p.tcp.dport, 80);

    // Ethernet padding after total_len is not payload.
    std::vector<std::uint8_t> padded = golden();
    padded.insert(padded.end(), 6, 0);
    HP_CHECK(parse_frame(padded.data(), padded.size(), p) == ParseStatus::OK);
    HP_CHECK_EQ(p.payload_len, 0);

    // ARP is valid but not turned into events.
    std::vector<std::uint8_t> arp = golden();
    arp[12] = 0x08;
    arp[13] = 0x06;
    HP_CHECK(parse_frame(arp.data(), arp.size(), p) == ParseStatus::NOT_IPV4);

    // A later fragment carries no L4 header: OK, no ports.
    std::vector<std::uint8_t> frag = golden();
    frag[20] = 0x00;
    frag[21] = 0x05;  // fragment offset 5, DF cleared
    HP_CHECK(parse_frame(frag.data(), frag.size(), p) == ParseStatus::OK);
    HP_CHECK(!p.l4_present);
}

HP_TEST(parse_rejects_inconsistent_headers) {
    ParsedPacket p;
    std::vector<std::uint8_t> bad_ihl = golden();
    bad_ihl[14] = 0x44;  // IHL 4
    HP_CHECK(parse_frame(bad_ihl.data(), bad_ihl.size(), p) == ParseStatus::MALFORMED);
    HP_CHECK(p.have_addrs);  // addresses were still readable
    HP_CHECK(p.ip.src == kA);

    std::vector<std::uint8_t> bad_ver = golden();
    bad_ver[14] = 0x65;
    HP_CHECK(parse_frame(bad_ver.data(), bad_ver.size(), p) == ParseStatus::MALFORMED);

    std::vector<std::uint8_t> big_total = golden();
    big_total[16] = 0xff;  // total_len far beyond what was captured
    HP_CHECK(parse_frame(big_total.data(), big_total.size(), p) == ParseStatus::MALFORMED);

    // Protocols we do not parse (GRE here) must still be bounds-checked against total_len.
    std::vector<std::uint8_t> gre_lie = golden();
    gre_lie[14 + 9] = 47;
    gre_lie[16] = 0x05;  // total_len 1324, only 44 captured
    HP_CHECK(parse_frame(gre_lie.data(), gre_lie.size(), p) == ParseStatus::MALFORMED);

    std::vector<std::uint8_t> small_total = golden();
    small_total[16] = 0;
    small_total[17] = 10;  // total_len < header length
    HP_CHECK(parse_frame(small_total.data(), small_total.size(), p) == ParseStatus::MALFORMED);

    std::vector<std::uint8_t> bad_off = golden();
    bad_off[14 + 20 + 12] = 0x40;  // TCP data offset 4 words
    HP_CHECK(parse_frame(bad_off.data(), bad_off.size(), p) == ParseStatus::MALFORMED);
    HP_CHECK(p.have_addrs);

    std::vector<std::uint8_t> huge_off = golden();
    huge_off[14 + 20 + 12] = 0xF0;  // offset 60 bytes but the segment holds 24
    HP_CHECK(parse_frame(huge_off.data(), huge_off.size(), p) == ParseStatus::MALFORMED);
}

// ---- real-capture quirks that Wireshark accepts and the parser must too -------------------------

HP_TEST(parse_accepts_offloaded_zero_ip_length) {
    std::vector<std::uint8_t> tso = golden();
    tso[16] = 0;
    tso[17] = 0;  // TSO: Npcap sees the segment before the NIC writes the length
    ParsedPacket p;
    HP_CHECK(parse_frame(tso.data(), tso.size(), p) == ParseStatus::OK);
    HP_CHECK(p.ip.tso_zero_len);
    HP_CHECK_EQ(p.ip.total_len, 44);  // taken from the capture
    HP_CHECK(p.l4_present);
    HP_CHECK_EQ(p.tcp.dport, 80);
    HP_CHECK(p.l4_checksum_ok);  // not checkable, so not reported bad
}

HP_TEST(parse_accepts_udp_first_fragment) {
    Bytes f = build_udp_packet(kA, kB, 5000, 6000, Bytes(100, 7));
    f.resize(14 + 20 + 8 + 20);  // first fragment: header + 20 bytes of a 108-byte datagram
    f[14 + 2] = 0;
    f[14 + 3] = 48;               // IP total length of this fragment
    f[14 + 6] = 0x20;             // More Fragments, offset 0
    f[14 + 7] = 0;
    ParsedPacket p;
    HP_CHECK(parse_frame(f.data(), f.size(), p) == ParseStatus::OK);
    HP_CHECK(p.l4_present);
    HP_CHECK_EQ(p.udp.dport, 6000);
    HP_CHECK_EQ(p.udp.length, 108);
    HP_CHECK_EQ(p.payload_len, 20);
    f[14 + 6] = 0x40;  // same bytes but claiming to be whole: the UDP length is a lie
    HP_CHECK(parse_frame(f.data(), f.size(), p) == ParseStatus::MALFORMED);
    HP_CHECK(std::string(p.why) == "udp length invalid");
}

HP_TEST(parse_accepts_snaplen_cut_records) {
    CaptureInfo cut;
    cut.truncated = true;
    ParsedPacket p;
    // Cut inside the TCP header: addresses kept, no ports, not malformed.
    HP_CHECK(parse_frame(kGoldenSyn, 14 + 20 + 10, p, cut) == ParseStatus::OK);
    HP_CHECK(p.snap_truncated);
    HP_CHECK(!p.l4_present);
    HP_CHECK(p.ip.src == kA);
    // The same bytes without the snaplen fact are a lying packet.
    HP_CHECK(parse_frame(kGoldenSyn, 14 + 20 + 10, p) == ParseStatus::MALFORMED);
    HP_CHECK(std::string(p.why) == "ip total length exceeds captured bytes");
    // Cut inside the payload: full TCP header, ports kept.
    Bytes d = build_tcp_packet(kA, kB, 40000, 443, tcpflag::PSH | tcpflag::ACK, 1, 1, Bytes(200, 'x'));
    HP_CHECK(parse_frame(d.data(), 14 + 20 + 20 + 30, p, cut) == ParseStatus::OK);
    HP_CHECK(p.l4_present);
    HP_CHECK_EQ(p.tcp.dport, 443);
    HP_CHECK(p.l4_checksum_ok);
}

HP_TEST(source_counts_accepted_quirks_and_names_malformed_reasons) {
    std::ostringstream os;
    PcapWriter w(os);
    std::vector<std::uint8_t> tso = golden();
    tso[16] = tso[17] = 0;
    w.write(1000000, tso);
    // A record whose original length is larger than what was stored (snaplen 70: inside the payload).
    Bytes big = build_tcp_packet(kA, kB, 40000, 443, tcpflag::PSH | tcpflag::ACK, 1, 1, Bytes(200, 'x'));
    std::string bytes = os.str();
    {
        std::ostringstream rec;
        PcapWriter tmp(rec);  // reuse the writer's record format, then patch the original length
        tmp.write(2000000, big.data(), 70);
        std::string r = rec.str().substr(24);
        const std::uint32_t orig = static_cast<std::uint32_t>(big.size());
        for (int i = 0; i < 4; ++i) r[12 + i] = static_cast<char>((orig >> (8 * i)) & 0xFF);
        bytes += r;
    }
    const std::vector<Event> ev = replay(bytes);
    PcapFileSource src(reader_from(bytes), SourceOptions{});
    Event e;
    while (src.next(e)) {
    }
    HP_CHECK_EQ(src.stats().malformed_events, 0u);
    HP_CHECK_EQ(src.stats().tso_zero_len, 1u);
    HP_CHECK_EQ(src.stats().snap_truncated, 1u);
    HP_CHECK_EQ(ev.size(), 2u);
    HP_CHECK_EQ(ev[1].dport, 443);
}

HP_TEST(parse_every_truncation_fails_cleanly) {
    for (std::size_t n = 0; n < kGoldenLen; ++n) {
        ParsedPacket p;
        const ParseStatus s = parse_frame(kGoldenSyn, n, p);
        HP_CHECK(s != ParseStatus::OK);
    }
    // Packets cut before the IP addresses cannot be attributed to a source.
    ParsedPacket p;
    parse_frame(kGoldenSyn, 14 + 19, p);
    HP_CHECK(!p.have_addrs);
    parse_frame(kGoldenSyn, 14 + 20 + 3, p);
    HP_CHECK(p.have_addrs);
}

HP_TEST(parse_garbage_never_crashes) {
    std::uint32_t s = 12345;
    auto rnd = [&s]() { s ^= s << 13; s ^= s >> 17; s ^= s << 5; return s; };
    for (int i = 0; i < 20000; ++i) {
        std::vector<std::uint8_t> b(rnd() % 120);
        for (auto& x : b) x = static_cast<std::uint8_t>(rnd());
        ParsedPacket p;
        parse_frame(b.data(), b.size(), p);
    }
    int still_valid = 0;
    for (int i = 0; i < 20000; ++i) {  // mutated valid frames reach deeper code paths
        std::vector<std::uint8_t> b = golden();
        for (int k = 0; k < 3; ++k) b[rnd() % b.size()] = static_cast<std::uint8_t>(rnd());
        if (rnd() % 4 == 0) b.resize(rnd() % b.size());
        ParsedPacket p;
        if (parse_frame(b.data(), b.size(), p) == ParseStatus::OK) ++still_valid;
    }
    // Many mutations hit harmless bytes (MACs, TTL, ids), so some frames must still parse;
    // the main assertion is "no crash" (run under ASan/UBSan: -DHP_SANITIZE=ON).
    HP_CHECK(still_valid > 0);
}

// ---- pcap ----------------------------------------------------------------------

HP_TEST(pcap_round_trip_all_four_variants) {
    std::vector<TracePacket> in = {{1700000000123456ull, golden()}, {1700000001000000ull, Bytes{1, 2, 3}}, {1700000002999999ull, Bytes{}}};
    for (int variant = 0; variant < 4; ++variant) {
        const bool nano = variant & 1, big = variant & 2;
        PcapReader r = reader_from(pcap_bytes(in, nano, big));
        HP_CHECK(r.is_open());
        HP_CHECK(r.nanosecond() == nano);
        HP_CHECK(r.big_endian() == big);
        PcapPacket p;
        for (const TracePacket& want : in) {
            HP_CHECK(r.next(p) == PcapStatus::OK);
            HP_CHECK_EQ(p.ts, want.ts);
            HP_CHECK(p.data == want.data);
            HP_CHECK_EQ(p.orig_len, want.data.size());
        }
        HP_CHECK(r.next(p) == PcapStatus::END);
    }
}

HP_TEST(pcap_truncated_files_fail_cleanly) {
    const std::string full = pcap_bytes({{1000000, golden()}, {2000000, golden()}});
    for (std::size_t n = 0; n < full.size(); ++n) {
        PcapReader r;
        const bool opened = r.open_stream(std::make_unique<std::istringstream>(full.substr(0, n)));
        if (n < 24) {
            HP_CHECK(!opened);
            continue;
        }
        HP_CHECK(opened);
        PcapPacket p;
        PcapStatus s = PcapStatus::OK;
        int got = 0;
        while ((s = r.next(p)) == PcapStatus::OK) ++got;
        const bool on_boundary = n == 24 || n == 24 + 16 + kGoldenLen;  // cut exactly between records
        HP_CHECK(s == (on_boundary ? PcapStatus::END : PcapStatus::TRUNCATED));
        HP_CHECK_EQ(got, n >= 24 + 16 + kGoldenLen ? 1 : 0);  // only whole records are returned
    }
}

HP_TEST(pcap_header_errors) {
    PcapReader r;
    std::string junk(40, 'x');
    HP_CHECK(!r.open_stream(std::make_unique<std::istringstream>(junk)));
    HP_CHECK(r.error().find("magic") != std::string::npos);

    const std::string ng("\x0a\x0d\x0d\x0a" + std::string(40, '\0'));
    PcapReader r2;
    HP_CHECK(!r2.open_stream(std::make_unique<std::istringstream>(ng)));
    HP_CHECK(r2.error().find("pcapng") != std::string::npos);

    std::string wrong_link = pcap_bytes({});
    wrong_link[20] = 113;  // Linux cooked capture, not Ethernet
    PcapReader r3;
    HP_CHECK(!r3.open_stream(std::make_unique<std::istringstream>(wrong_link)));
    HP_CHECK(r3.error().find("link type") != std::string::npos);

    std::string huge = pcap_bytes({{1, golden()}});
    huge[24 + 8 + 3] = 0x7f;  // caplen ~2 GB
    PcapReader r4 = reader_from(huge);
    PcapPacket p;
    HP_CHECK(r4.next(p) == PcapStatus::BAD_RECORD);

    PcapReader r5;
    HP_CHECK(!r5.open("/nonexistent/definitely.pcap"));
}

// ---- scan classification --------------------------------------------------------

HP_TEST(classify_flags) {
    using namespace tcpflag;
    HP_CHECK(classify_tcp_flags(SYN) == ScanHint::SYN_ONLY);
    HP_CHECK(classify_tcp_flags(SYN | ACK) == ScanHint::NONE);
    HP_CHECK(classify_tcp_flags(FIN) == ScanHint::FIN);
    HP_CHECK(classify_tcp_flags(FIN | ACK) == ScanHint::NONE);  // normal close
    HP_CHECK(classify_tcp_flags(0) == ScanHint::NULL_SCAN);
    HP_CHECK(classify_tcp_flags(FIN | PSH | URG) == ScanHint::XMAS);
    HP_CHECK(classify_tcp_flags(ACK) == ScanHint::NONE);
    HP_CHECK(classify_tcp_flags(PSH | ACK) == ScanHint::NONE);
    HP_CHECK(classify_tcp_flags(RST) == ScanHint::NONE);
    HP_CHECK(classify_tcp_flags(RST | ACK) == ScanHint::NONE);
}

// ---- PcapFileSource -------------------------------------------------------------

HP_TEST(source_emits_exact_events) {
    std::vector<TracePacket> pk;
    pk.push_back({5000000, build_tcp_packet(kA, kB, 40000, 80, tcpflag::SYN, 7, 0)});
    pk.push_back({6000000, build_udp_packet(kA, kB, 5353, 53, dns_query_payload(1, "a.example"))});
    pk.push_back({7000000, build_icmp_echo(kA, kB, false, 9, 1)});
    Bytes arp(60, 0);
    arp[12] = 0x08;
    arp[13] = 0x06;
    pk.push_back({7500000, arp});
    Bytes cut = build_tcp_packet(kA, kB, 40000, 80, tcpflag::SYN, 7, 0);
    cut.resize(14 + 20 + 6);  // TCP header cut short
    pk.push_back({8000000, cut});
    pk.push_back({9000000, Bytes(10, 0xAB)});  // too short to even be Ethernet

    SourceStats st;
    const std::vector<Event> ev = replay(pcap_bytes(pk), {}, &st);
    HP_CHECK_EQ(ev.size(), 4u);  // ARP and the runt are skipped
    HP_CHECK_EQ(st.skipped_non_ip, 1u);
    HP_CHECK_EQ(st.skipped_unparseable, 1u);
    HP_CHECK_EQ(st.packets_read, 6u);

    HP_CHECK_EQ(ev[0].ts, 5000000u);
    HP_CHECK(ev[0].kind == EventKind::PACKET);
    HP_CHECK(ev[0].proto == Proto::TCP);
    HP_CHECK(ev[0].src == kA && ev[0].dst == kB);
    HP_CHECK_EQ(ev[0].sport, 40000);
    HP_CHECK_EQ(ev[0].dport, 80);
    HP_CHECK_EQ(ev[0].tcp_flags, tcpflag::SYN);
    HP_CHECK_EQ(ev[0].length, 44);
    HP_CHECK(ev[0].hint == ScanHint::SYN_ONLY);

    HP_CHECK(ev[1].proto == Proto::UDP);
    HP_CHECK_EQ(ev[1].dport, 53);
    HP_CHECK(ev[1].hint == ScanHint::NONE);  // normal DNS
    HP_CHECK(ev[2].proto == Proto::ICMP);
    HP_CHECK(ev[2].hint == ScanHint::NONE);

    HP_CHECK(ev[3].hint == ScanHint::MALFORMED);
    HP_CHECK(ev[3].src == kA);  // still attributable
    HP_CHECK_EQ(ev[3].ts, 8000000u);
    HP_CHECK_EQ(st.malformed_events, 1u);
}

HP_TEST(source_checksum_policy) {
    Bytes bad = build_tcp_packet(kA, kB, 40000, 80, tcpflag::SYN, 7, 0);
    bad[14 + 20 + 5] ^= 0x01;  // flip a bit in the sequence number: TCP checksum no longer matches
    const std::string pcap = pcap_bytes({{1000000, bad}});

    HP_CHECK(replay(pcap)[0].hint == ScanHint::SYN_ONLY);  // default: ignore, offloaded captures lie
    SourceOptions strict;
    strict.verify_checksums = true;
    HP_CHECK(replay(pcap, strict)[0].hint == ScanHint::MALFORMED);

    Bytes good = build_tcp_packet(kA, kB, 40000, 80, tcpflag::SYN, 7, 0);
    HP_CHECK(replay(pcap_bytes({{1000000, good}}), strict)[0].hint == ScanHint::SYN_ONLY);

    Config cfg;
    cfg.parse("wire.verify_checksums = 1\nwire.pcap_paced = 1\nwire.syn_hint_mode = resolved\nwire.warmup_s = 12\n");
    const SourceOptions o = SourceOptions::from_config(cfg);
    HP_CHECK(o.verify_checksums && o.paced && o.tracker.syn_resolved && o.use_tracker);
    HP_CHECK_EQ(o.tracker.warmup_us, 12 * kUsPerSec);
}

HP_TEST(source_paced_replay_reports_capture_gaps) {
    std::vector<TracePacket> pk = {{1000000, build_icmp_echo(kA, kB, false, 1, 1)},
                                   {1250000, build_icmp_echo(kA, kB, false, 1, 2)},
                                   {1250000, build_icmp_echo(kA, kB, false, 1, 3)}};
    std::vector<TimeUs> gaps;
    SourceOptions o;
    o.paced = true;
    o.pace = [&gaps](TimeUs g) { gaps.push_back(g); };
    replay(pcap_bytes(pk), o);
    HP_CHECK_EQ(gaps.size(), 1u);  // first packet and a zero gap do not wait
    HP_CHECK_EQ(gaps[0], 250000u);
    gaps.clear();
    o.paced = false;
    replay(pcap_bytes(pk), o);
    HP_CHECK(gaps.empty());
}

HP_TEST(source_open_reports_errors) {
    std::unique_ptr<PcapFileSource> s;
    std::string err;
    HP_CHECK(!PcapFileSource::open("/nonexistent/x.pcap", {}, s, err));
    HP_CHECK(!err.empty());
}

// ---- tracegen -------------------------------------------------------------------

HP_TEST(tracegen_is_deterministic) {
    const Trace a = make_mvp_trace(7), b = make_mvp_trace(7), c = make_mvp_trace(8);
    HP_CHECK(pcap_bytes(a.packets) == pcap_bytes(b.packets));
    HP_CHECK(pcap_bytes(a.packets) != pcap_bytes(c.packets));
    std::ostringstream x, y;
    write_truth_csv(a, x);
    write_truth_csv(b, y);
    HP_CHECK(x.str() == y.str());
}

HP_TEST(tracegen_output_is_valid_on_the_wire) {
    const Trace t = make_mvp_trace(3);
    HP_CHECK(t.packets.size() > 100);
    TimeUs prev = 0;
    for (const TracePacket& p : t.packets) {
        HP_CHECK(p.ts >= prev);  // time-ordered
        prev = p.ts;
        ParsedPacket pp;
        HP_CHECK(parse_frame(p.data.data(), p.data.size(), pp) == ParseStatus::OK);
        HP_CHECK(pp.ip.checksum_ok);
        HP_CHECK(pp.l4_checksum_ok);
        HP_CHECK_EQ(p.data.size() >= 60, true);
    }
    // Strict replay of the whole trace yields no MALFORMED events.
    SourceOptions strict;
    strict.verify_checksums = true;
    SourceStats st;
    replay(pcap_bytes(t.packets), strict, &st);
    HP_CHECK_EQ(st.malformed_events, 0u);
    HP_CHECK_EQ(st.events, t.packets.size());
}

HP_TEST(tracegen_attacks_start_after_warmup_and_truth_round_trips) {
    const Trace t = make_mvp_trace(1);
    int attacks = 0, benign = 0;
    for (const TruthRow& r : t.truth) {
        if (r.is_attack()) {
            ++attacks;
            HP_CHECK(r.start >= kTraceEpochUs + 30 * kUsPerSec);
        } else {
            ++benign;
        }
        HP_CHECK(r.end >= r.start);
    }
    HP_CHECK_EQ(attacks, 2);
    HP_CHECK(benign >= 6);
    std::ostringstream os;
    write_truth_csv(t, os);
    std::istringstream is(os.str());
    std::vector<TruthRow> back;
    HP_CHECK(read_truth_csv(is, back));
    HP_CHECK_EQ(back.size(), t.truth.size());
    HP_CHECK(back[0].src == t.truth[0].src && back[0].cls == t.truth[0].cls && back[0].start == t.truth[0].start);
    Ipv4 ip;
    HP_CHECK(parse_ipv4_string("10.0.1.15", ip) && ip == make_ipv4(10, 0, 1, 15));
    HP_CHECK(!parse_ipv4_string("10.0.1.256", ip));
    HP_CHECK(!parse_ipv4_string("garbage", ip));
}

HP_TEST(stateless_flag_scans_get_their_hints) {
    TraceBuilder b(5);
    b.add_flag_scan(kA, kB, 1000000, 3, 100, 1000, tcpflag::FIN, "fin_scan");
    b.add_flag_scan(kA, kB, 2000000, 3, 100, 1000, 0, "null_scan");
    b.add_flag_scan(kA, kB, 3000000, 3, 100, 1000, tcpflag::FIN | tcpflag::PSH | tcpflag::URG, "xmas_scan");
    const Trace t = b.finish();
    std::map<ScanHint, int> counts;
    for (const Event& e : replay(pcap_bytes(t.packets))) {
        if (e.src == kA) ++counts[e.hint];
        else HP_CHECK(e.hint == ScanHint::NONE);  // server RSTs carry no hint
    }
    HP_CHECK_EQ(counts[ScanHint::FIN], 3);
    HP_CHECK_EQ(counts[ScanHint::NULL_SCAN], 3);
    HP_CHECK_EQ(counts[ScanHint::XMAS], 3);
}

// ---- end to end: generated trace -> pcap -> source -> mock detector --------------

HP_TEST(end_to_end_replay_catches_attackers_only) {
    const Trace t = make_mvp_trace(1);
    const std::string pcap = pcap_bytes(t.packets);
    SourceOptions strict;
    strict.verify_checksums = true;
    PcapFileSource src(reader_from(pcap), strict);
    ThresholdDetector det({}, 10);
    std::set<std::uint32_t> flagged;
    Event e;
    while (src.next(e)) {
        if (e.hint == ScanHint::NONE) continue;  // the real engine ignores NONE too
        if (det.on_event(e).action != Action::ALLOW) flagged.insert(e.src.v);
    }
    std::set<std::uint32_t> attackers;
    for (const TruthRow& r : t.truth)
        if (r.is_attack()) attackers.insert(r.src.v);
    HP_CHECK(flagged == attackers);
}

HP_TEST(wire_scaffold_links) { HP_CHECK(std::string(hp::wire::version()).size() > 0); }

HP_TEST_MAIN()
