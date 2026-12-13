// The containers seam (HP_OWN_DS): the flow tracker on Split A's HashTable (all three modes) and
// MinHeap must produce exactly the events it produces on std containers.
#include <cstdint>
#include <vector>

#include "common/hp_test.h"
#include "parser/packet.h"
#include "tcp_track/core_ds.h"
#include "tcp_track/tracker.h"
#include "tracegen/tracegen.h"

using namespace hp;
using namespace hp::wire;
namespace f = hp::tcpflag;

namespace {

std::vector<PacketInfo> random_traffic(std::uint32_t seed, int n) {
    std::uint32_t s = seed;
    auto rnd = [&s]() { s ^= s << 13; s ^= s >> 17; s ^= s << 5; return s; };
    const std::uint8_t fl[] = {f::SYN, f::SYN | f::ACK, f::ACK, f::PSH | f::ACK, f::FIN | f::ACK, f::RST, f::RST | f::ACK, f::FIN, 0};
    std::vector<PacketInfo> v;
    TimeUs now = 1000 * kUsPerSec;
    for (int i = 0; i < n; ++i) {
        now += rnd() % 5 == 0 ? (rnd() % 40) * kUsPerSec : rnd() % 3000;
        PacketInfo p;
        p.ts = now;
        p.has_l4 = true;
        const Ipv4 a = make_ipv4(10, 0, 0, 1 + rnd() % 6), b = make_ipv4(10, 0, 1, 1 + rnd() % 4);
        const std::uint16_t pa = static_cast<std::uint16_t>(1000 + rnd() % 20), pb = static_cast<std::uint16_t>(80 + rnd() % 4);
        const bool fwd = rnd() & 1;
        p.src = fwd ? a : b;
        p.dst = fwd ? b : a;
        p.sport = fwd ? pa : pb;
        p.dport = fwd ? pb : pa;
        const std::uint32_t kind = rnd() % 12;
        if (kind < 2) {
            p.proto = Proto::UDP;
            if (kind == 1 && rnd() % 3 == 0) p.dst = make_ipv4(224, 0, 0, 251);  // group queries too
        } else if (kind == 2) {
            p.proto = Proto::ICMP;
            p.icmp_unreach = true;
            p.icmp_code = static_cast<std::uint8_t>(rnd() % 4);
            p.inner_proto = rnd() & 1 ? Proto::TCP : Proto::UDP;
            p.inner_src = a;
            p.inner_sport = pa;
            p.inner_dst = b;
            p.inner_dport = pb;
        } else {
            p.proto = Proto::TCP;
            p.flags = fl[rnd() % 9];
            p.payload_len = static_cast<std::uint16_t>(rnd() % 3 ? 0 : 30);
        }
        v.push_back(p);
    }
    return v;
}

// The compare trace as the source would hand it to the tracker.
std::vector<PacketInfo> compare_trace_packets() {
    std::vector<PacketInfo> v;
    for (const TracePacket& tp : make_compare_trace(1).packets) {
        ParsedPacket p;
        if (parse_frame(tp.data.data(), tp.data.size(), p) != ParseStatus::OK) continue;
        PacketInfo i;
        i.ts = tp.ts;
        i.proto = p.proto;
        i.has_l4 = p.l4_present;
        i.src = p.ip.src;
        i.dst = p.ip.dst;
        i.length = p.ip.total_len;
        i.payload_len = p.payload_len;
        if (p.proto == Proto::TCP) {
            i.sport = p.tcp.sport;
            i.dport = p.tcp.dport;
            i.flags = p.tcp.flags;
        } else if (p.proto == Proto::UDP) {
            i.sport = p.udp.sport;
            i.dport = p.udp.dport;
        } else if (p.proto == Proto::ICMP && p.icmp.type == 3 && p.icmp_inner.valid) {
            i.icmp_unreach = true;
            i.icmp_code = p.icmp.code;
            i.inner_proto = p.icmp_inner.proto;
            i.inner_src = p.icmp_inner.src;
            i.inner_dst = p.icmp_inner.dst;
            i.inner_sport = p.icmp_inner.sport;
            i.inner_dport = p.icmp_inner.dport;
        }
        v.push_back(i);
    }
    return v;
}

template <class Tracker>
std::vector<Event> run(const std::vector<PacketInfo>& in, bool resolved, std::size_t cap) {
    TrackerOptions o;
    o.syn_resolved = resolved;
    o.warmup_us = 5 * kUsPerSec;
    o.max_flows = cap;
    Tracker t(o);
    std::vector<Event> out;
    for (const PacketInfo& p : in) t.on_packet(p, out);
    t.flush(out);
    return out;
}

bool same(const std::vector<Event>& x, const std::vector<Event>& y) {
    if (x.size() != y.size()) return false;
    for (std::size_t i = 0; i < x.size(); ++i) {
        const Event& a = x[i];
        const Event& b = y[i];
        if (a.ts != b.ts || a.src != b.src || a.dst != b.dst || a.sport != b.sport || a.dport != b.dport ||
            a.hint != b.hint || a.aux != b.aux || a.proto != b.proto || a.tcp_flags != b.tcp_flags)
            return false;
    }
    return true;
}

template <core::HashMode M>
void check_mode(const std::vector<PacketInfo>& in, std::size_t cap) {
    for (bool resolved : {false, true}) {
        const std::vector<Event> ref = run<FlowTracker<StdFlowTable>>(in, resolved, cap);
        HP_CHECK(ref.size() > 100);
        HP_CHECK(same(ref, run<FlowTracker<CoreFlowTable<M>, CoreMinHeap>>(in, resolved, cap)));
    }
}

}  // namespace

HP_TEST(core_structures_match_std_on_random_traffic_with_eviction) {
    const std::vector<PacketInfo> in = random_traffic(7, 60000);
    check_mode<core::HashMode::Chaining>(in, 40);  // a small cap exercises the capacity path
    check_mode<core::HashMode::OpenAddressing>(in, 40);
    check_mode<core::HashMode::Std>(in, 40);
}

HP_TEST(core_structures_match_std_on_the_compare_trace) {
    const std::vector<PacketInfo> in = compare_trace_packets();
    check_mode<core::HashMode::Chaining>(in, 100000);
    check_mode<core::HashMode::OpenAddressing>(in, 100000);
}

HP_TEST(core_tracker_alias_is_split_a_structures) {
    CoreTracker t;  // the type PcapFileSource uses under HP_OWN_DS
    std::vector<Event> out;
    PacketInfo p;
    p.ts = 1000;
    p.proto = Proto::TCP;
    p.has_l4 = true;
    p.src = make_ipv4(10, 0, 0, 5);
    p.dst = make_ipv4(10, 0, 0, 1);
    p.sport = 40000;
    p.dport = 80;
    p.flags = f::SYN;
    t.on_packet(p, out);
    HP_CHECK_EQ(out.size(), 1u);
    HP_CHECK(out[0].hint == ScanHint::SYN_ONLY);
    HP_CHECK_EQ(t.flows(), 1u);
}

HP_TEST_MAIN()
