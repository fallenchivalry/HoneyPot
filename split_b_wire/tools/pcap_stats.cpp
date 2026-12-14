// hp_pcap_stats <trace.pcap> [--all]
// Summary of a capture as Split B's parser sees it: protocol mix, top talkers, TCP handshakes per
// connection, DNS and ARP activity, and every packet the parser rejects with the reason and its
// Wireshark frame number.
// Compare its counts with Wireshark (Statistics > Protocol Hierarchy, Conversations) to validate
// the parser against a real capture.
//   --all   list every malformed frame instead of the first 20
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <vector>

#include "common/event.h"
#include "parser/arp.h"
#include "parser/dns.h"
#include "parser/packet.h"
#include "tcp_track/tracker.h"
#include "pcap/pcap_io.h"

using namespace hp;
using namespace hp::wire;

namespace {

const char* ether_name(std::uint16_t t) {
    switch (t) {
        case 0x0806: return "ARP";
        case 0x86DD: return "IPv6";
        case 0x88CC: return "LLDP";
        case 0x888E: return "EAPOL";
        default: return nullptr;
    }
}

std::uint16_t ethertype_of(const std::vector<std::uint8_t>& d) {
    if (d.size() < 14) return 0;
    std::uint16_t t = static_cast<std::uint16_t>((d[12] << 8) | d[13]);
    if (t == 0x8100 && d.size() >= 18) t = static_cast<std::uint16_t>((d[16] << 8) | d[17]);
    return t;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: hp_pcap_stats <trace.pcap> [--all]\n");
        return 1;
    }
    bool all = false, json = false;
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--all") == 0) all = true;
        else if (std::strcmp(argv[i], "--json") == 0) json = true;
    }
    PcapReader reader;
    if (!reader.open(argv[1])) {
        std::fprintf(stderr, "%s\n", reader.error().c_str());
        return 1;
    }

    std::uint64_t frames = 0, ipv4 = 0, tso = 0, snapcut = 0, frags = 0, bad_ip_sum = 0, bad_l4_sum = 0;
    std::map<std::string, std::uint64_t> proto, non_ip;
    std::map<std::uint32_t, std::uint64_t> talkers;
    std::uint64_t rst = 0;
    // Handshakes per connection, not per packet: a retransmitted SYN-ACK must not count twice.
    std::set<std::tuple<std::uint32_t, std::uint32_t, std::uint16_t, std::uint16_t>> syn_flows, answered, synack_flows;
    std::uint64_t dns_queries = 0, dns_responses = 0, dns_nx = 0, dns_bad = 0;
    std::map<std::string, std::uint64_t> dns_names;
    std::uint64_t arp_req = 0, arp_rep = 0, arp_grat = 0, arp_bad = 0;
    std::map<std::uint32_t, std::set<std::uint64_t>> arp_macs;  // IP -> MACs that claimed it
    std::map<std::string, std::uint64_t> why_count;
    std::vector<std::pair<std::uint64_t, std::string>> malformed;  // (frame number, reason)
    TimeUs first = 0, last = 0;

    PcapPacket pkt;
    PcapStatus st;
    while ((st = reader.next(pkt)) == PcapStatus::OK) {
        ++frames;  // Wireshark numbers frames from 1, in file order, the same as this counter
        if (frames == 1) first = pkt.ts;
        last = pkt.ts;
        ParsedPacket p;
        CaptureInfo cap;
        cap.truncated = pkt.orig_len > pkt.data.size();
        const ParseStatus ps = parse_frame(pkt.data.data(), pkt.data.size(), p, cap);
        if (ps == ParseStatus::NOT_IPV4) {
            const std::uint16_t t = ethertype_of(pkt.data);
            if (t == kEtherArp) {
                ByteReader r(pkt.data.data(), pkt.data.size());
                EthHeader eth;
                ArpPacket a;
                if (parse_ethernet(r, eth) && parse_arp(r, a)) {
                    arp_req += a.is_request();
                    arp_rep += a.is_reply();
                    arp_grat += a.is_gratuitous();
                    std::uint64_t mac = 0;
                    for (int i = 0; i < 6; ++i) mac = (mac << 8) | a.sender_mac[i];
                    if (a.sender_ip.v != 0) arp_macs[a.sender_ip.v].insert(mac);  // 0.0.0.0 = ARP probe
                } else {
                    ++arp_bad;
                }
            }
            const char* n = ether_name(t);
            char buf[16];
            std::snprintf(buf, sizeof buf, "0x%04x", t);
            ++non_ip[n ? n : buf];
            continue;
        }
        if (ps == ParseStatus::MALFORMED) {
            const std::string why = p.why ? p.why : "unknown";
            ++why_count[why];
            malformed.emplace_back(frames, why);
            continue;
        }
        ++ipv4;
        tso += p.ip.tso_zero_len;
        snapcut += p.snap_truncated;
        frags += p.ip.more_fragments || p.ip.frag_offset != 0;
        bad_ip_sum += !p.ip.checksum_ok;
        bad_l4_sum += !p.l4_checksum_ok;
        ++talkers[p.ip.src.v];
        switch (p.proto) {
            case Proto::TCP: {
                ++proto["TCP"];
                if (!p.l4_present) break;
                const std::uint8_t f = p.tcp.flags & (tcpflag::SYN | tcpflag::ACK);
                // Keyed by the initiator's view: (client, server, client port, server port).
                if (f == tcpflag::SYN) syn_flows.emplace(p.ip.src.v, p.ip.dst.v, p.tcp.sport, p.tcp.dport);
                if (f == (tcpflag::SYN | tcpflag::ACK)) {
                    const auto k = std::make_tuple(p.ip.dst.v, p.ip.src.v, p.tcp.dport, p.tcp.sport);
                    synack_flows.insert(k);
                    if (syn_flows.count(k)) answered.insert(k);
                }
                rst += (p.tcp.flags & tcpflag::RST) != 0;
                break;
            }
            case Proto::UDP: {
                const bool dns = p.l4_present && (p.udp.sport == 53 || p.udp.dport == 53);
                ++proto[dns ? "UDP (DNS port 53)" : "UDP (other)"];
                if (!dns || p.ip.more_fragments || p.ip.frag_offset) break;
                DnsMessage m;
                if (!parse_dns(pkt.data.data() + p.payload_off, p.payload_len, m)) {
                    ++dns_bad;
                    break;
                }
                if (m.is_response) {
                    ++dns_responses;
                    dns_nx += m.rcode == kDnsNxDomain;
                } else {
                    ++dns_queries;
                    for (const DnsQuestion& q : m.questions) ++dns_names[q.name.empty() ? "<root>" : q.name];
                }
                break;
            }
            case Proto::ICMP: ++proto["ICMP"]; break;
            default: ++proto["other IP protocol"]; break;
        }
    }
    if (st != PcapStatus::END && !json) std::printf("WARNING: file ended early: %s\n\n", reader.error().c_str());

    if (json) {  // one object for app/console; same numbers as the text report below
        auto q = [](const std::string& x) {
            std::string o = "\"";
            for (char c : x) {
                if (c == '"' || c == '\\') o += '\\';
                if (static_cast<unsigned char>(c) >= 0x20) o += c;  // DNS names come from the capture
            }
            return o + "\"";
        };
        auto obj = [&](const std::map<std::string, std::uint64_t>& m) {
            std::string o = "{";
            for (const auto& kv : m) o += (o.size() > 1 ? "," : "") + q(kv.first) + ":" + std::to_string(kv.second);
            return o + "}";
        };
        std::uint64_t synack_only_j = 0;
        for (const auto& k : synack_flows) synack_only_j += syn_flows.count(k) == 0;
        std::vector<std::pair<std::uint64_t, std::uint32_t>> tt;
        for (const auto& kv : talkers) tt.emplace_back(kv.second, kv.first);
        std::sort(tt.rbegin(), tt.rend());
        std::vector<std::pair<std::uint64_t, std::string>> names;
        for (const auto& kv : dns_names) names.emplace_back(kv.second, kv.first);
        std::sort(names.begin(), names.end(), [](const auto& a, const auto& b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
        std::size_t conflicts_j = 0;
        for (const auto& kv : arp_macs) conflicts_j += kv.second.size() > 1;
        std::printf("{\"frames\":%llu,\"duration_s\":%.3f,\"ipv4\":%llu,\"protocols\":%s,\"non_ip\":%s,",
                    (unsigned long long)frames, frames ? double(last - first) / 1e6 : 0.0, (unsigned long long)ipv4,
                    obj(proto).c_str(), obj(non_ip).c_str());
        std::printf("\"malformed\":%zu,\"tso_zero_len\":%llu,\"snap_truncated\":%llu,\"fragments\":%llu,"
                    "\"bad_ip_checksum\":%llu,\"bad_l4_checksum\":%llu,",
                    malformed.size(), (unsigned long long)tso, (unsigned long long)snapcut, (unsigned long long)frags,
                    (unsigned long long)bad_ip_sum, (unsigned long long)bad_l4_sum);
        std::printf("\"tcp\":{\"opened\":%zu,\"answered\":%zu,\"synack_without_syn\":%llu,\"rst\":%llu},",
                    syn_flows.size(), answered.size(), (unsigned long long)synack_only_j, (unsigned long long)rst);
        std::printf("\"dns\":{\"queries\":%llu,\"responses\":%llu,\"nxdomain\":%llu,\"unparseable\":%llu,\"top\":[",
                    (unsigned long long)dns_queries, (unsigned long long)dns_responses, (unsigned long long)dns_nx,
                    (unsigned long long)dns_bad);
        for (std::size_t i = 0; i < names.size() && i < 5; ++i)
            std::printf("%s[%s,%llu]", i ? "," : "", q(names[i].second).c_str(), (unsigned long long)names[i].first);
        std::printf("]},\"arp\":{\"requests\":%llu,\"replies\":%llu,\"gratuitous\":%llu,\"malformed\":%llu,\"conflicts\":%zu},",
                    (unsigned long long)arp_req, (unsigned long long)arp_rep, (unsigned long long)arp_grat,
                    (unsigned long long)arp_bad, conflicts_j);
        std::printf("\"top_talkers\":[");
        for (std::size_t i = 0; i < tt.size() && i < 8; ++i)
            std::printf("%s[%s,%llu]", i ? "," : "", q(to_string(Ipv4{tt[i].second})).c_str(), (unsigned long long)tt[i].first);
        std::printf("],\"malformed_frames\":[");
        for (std::size_t i = 0; i < malformed.size() && i < 50; ++i)
            std::printf("%s[%llu,%s]", i ? "," : "", (unsigned long long)malformed[i].first, q(malformed[i].second).c_str());
        std::printf("],\"error\":%s}\n", q(st == PcapStatus::END ? "" : reader.error()).c_str());
        return 0;
    }
    std::printf("%s: %llu frames over %.1f s (%s, %s-endian)\n\n", argv[1], (unsigned long long)frames,
                frames ? double(last - first) / 1e6 : 0.0, reader.nanosecond() ? "ns" : "us",
                reader.big_endian() ? "big" : "little");
    std::printf("IPv4 parsed      %llu\n", (unsigned long long)ipv4);
    for (const auto& kv : proto) std::printf("  %-18s %llu\n", kv.first.c_str(), (unsigned long long)kv.second);
    std::uint64_t nonip_total = 0;
    for (const auto& kv : non_ip) nonip_total += kv.second;
    std::printf("non-IPv4 frames  %llu   (Wireshark filter: !ip)\n", (unsigned long long)nonip_total);
    for (const auto& kv : non_ip) std::printf("  %-18s %llu\n", kv.first.c_str(), (unsigned long long)kv.second);
    std::printf("malformed        %llu   (Wireshark filter: _ws.malformed)\n\n", (unsigned long long)malformed.size());

    std::printf("accepted quirks: %llu offloaded (IP length 0), %llu cut by snaplen, %llu fragments\n",
                (unsigned long long)tso, (unsigned long long)snapcut, (unsigned long long)frags);
    std::printf("bad checksums:   %llu IP, %llu TCP/UDP/ICMP  (normal on the capturing host: checksum offload)\n\n",
                (unsigned long long)bad_ip_sum, (unsigned long long)bad_l4_sum);
    std::uint64_t synack_only = 0;  // SYN-ACK whose SYN was not captured (capture began mid-handshake)
    for (const auto& k : synack_flows) synack_only += syn_flows.count(k) == 0;
    std::printf("TCP connections: %zu opened (SYN), %zu answered (SYN-ACK)", syn_flows.size(), answered.size());
    if (!syn_flows.empty()) std::printf(" = %.0f%%", 100.0 * double(answered.size()) / double(syn_flows.size()));
    std::printf("; %llu SYN-ACK without a captured SYN; %llu RST packets\n", (unsigned long long)synack_only,
                (unsigned long long)rst);
    std::printf("DNS:             %llu queries, %llu responses (%llu NXDOMAIN), %llu not parseable as DNS\n",
                (unsigned long long)dns_queries, (unsigned long long)dns_responses, (unsigned long long)dns_nx,
                (unsigned long long)dns_bad);
    if (!dns_names.empty()) {
        std::vector<std::pair<std::uint64_t, std::string>> names;
        for (const auto& kv : dns_names) names.emplace_back(kv.second, kv.first);
        std::sort(names.begin(), names.end(), [](const auto& a, const auto& b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
        std::printf("  top queried:  ");
        for (std::size_t i = 0; i < names.size() && i < 5; ++i)
            std::printf("%s%s (%llu)", i ? ", " : "", names[i].second.c_str(), (unsigned long long)names[i].first);
        std::printf("\n");
    }
    std::size_t conflicts = 0;
    for (const auto& kv : arp_macs) conflicts += kv.second.size() > 1;
    std::printf("ARP:             %llu requests, %llu replies, %llu gratuitous, %llu malformed; %zu IP(s) claimed by more than one MAC\n\n",
                (unsigned long long)arp_req, (unsigned long long)arp_rep, (unsigned long long)arp_grat,
                (unsigned long long)arp_bad, conflicts);
    for (const auto& kv : arp_macs)
        if (kv.second.size() > 1)
            std::printf("  informational: %s claimed by %zu MACs (normal after a DHCP change; also what ARP spoofing looks like)\n",
                        to_string(Ipv4{kv.first}).c_str(), kv.second.size());

    std::vector<std::pair<std::uint64_t, std::uint32_t>> top;
    for (const auto& kv : talkers) top.emplace_back(kv.second, kv.first);
    std::sort(top.rbegin(), top.rend());
    std::printf("top talkers (packets sent):\n");
    for (std::size_t i = 0; i < top.size() && i < 5; ++i)
        std::printf("  %-15s %llu\n", to_string(Ipv4{top[i].second}).c_str(), (unsigned long long)top[i].first);

    if (!malformed.empty()) {
        std::printf("\nmalformed by reason:\n");
        for (const auto& kv : why_count) std::printf("  %-40s %llu\n", kv.first.c_str(), (unsigned long long)kv.second);
        std::printf("\nmalformed frames (Wireshark: Go > Go to Packet):\n");
        const std::size_t n = all ? malformed.size() : std::min<std::size_t>(20, malformed.size());
        for (std::size_t i = 0; i < n; ++i)
            std::printf("  frame %-7llu %s\n", (unsigned long long)malformed[i].first, malformed[i].second.c_str());
        if (n < malformed.size()) std::printf("  ... %zu more (use --all)\n", malformed.size() - n);
    }
    return 0;
}
