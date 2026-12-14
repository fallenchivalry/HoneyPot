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
#include "pcap/pcap_io.h"
#include "pcap/pcap_source.h"
#include "tcp_track/tracker.h"
#include "tracegen/tracegen.h"

using namespace hp;
using namespace hp::wire;
namespace f = hp::tcpflag;

namespace {

const Ipv4 C = make_ipv4(10, 0, 0, 5), S = make_ipv4(10, 0, 0, 1);
const TimeUs T = 1000 * kUsPerSec;  // arbitrary trace start

PacketInfo tcp(TimeUs ts, Ipv4 src, std::uint16_t sp, Ipv4 dst, std::uint16_t dp, std::uint8_t flags,
               std::uint16_t payload = 0) {
    PacketInfo p;
    p.ts = ts;
    p.proto = Proto::TCP;
    p.has_l4 = true;
    p.src = src;
    p.sport = sp;
    p.dst = dst;
    p.dport = dp;
    p.flags = flags;
    p.payload_len = payload;
    p.length = static_cast<std::uint16_t>(40 + payload);
    return p;
}

PacketInfo udp(TimeUs ts, Ipv4 src, std::uint16_t sp, Ipv4 dst, std::uint16_t dp) {
    PacketInfo p;
    p.ts = ts;
    p.proto = Proto::UDP;
    p.has_l4 = true;
    p.src = src;
    p.sport = sp;
    p.dst = dst;
    p.dport = dp;
    return p;
}

PacketInfo echo(TimeUs ts) {  // an unrelated packet that just moves the clock
    PacketInfo p;
    p.ts = ts;
    p.proto = Proto::ICMP;
    p.has_l4 = true;
    p.src = make_ipv4(10, 9, 9, 9);
    p.dst = make_ipv4(10, 9, 9, 8);
    return p;
}

PacketInfo unreach(TimeUs ts, Ipv4 from, Ipv4 to, std::uint8_t code, Proto inner, Ipv4 isrc, std::uint16_t isp, Ipv4 idst,
                   std::uint16_t idp) {
    PacketInfo p = echo(ts);
    p.src = from;
    p.dst = to;
    p.icmp_unreach = true;
    p.icmp_code = code;
    p.inner_proto = inner;
    p.inner_src = isrc;
    p.inner_sport = isp;
    p.inner_dst = idst;
    p.inner_dport = idp;
    return p;
}

TrackerOptions opts(bool resolved = false, TimeUs warmup = 0) {
    TrackerOptions o;
    o.syn_resolved = resolved;
    o.warmup_us = warmup;
    return o;
}

template <class Tr>
std::vector<Event> feed(Tr& t, const PacketInfo& p) {
    std::vector<Event> out;
    t.on_packet(p, out);
    return out;
}
template <class Tr>
std::vector<Event> flush(Tr& t) {
    std::vector<Event> out;
    t.flush(out);
    return out;
}

// A complete handshake C:40000 -> S:80 starting at ts; returns the time of the final ACK.
template <class Tr>
TimeUs handshake(Tr& t, TimeUs ts, std::uint16_t sp = 40000, std::uint16_t dp = 80) {
    feed(t, tcp(ts, C, sp, S, dp, f::SYN));
    feed(t, tcp(ts + 300, S, dp, C, sp, f::SYN | f::ACK));
    feed(t, tcp(ts + 600, C, sp, S, dp, f::ACK));
    return ts + 600;
}

int count_hint(const std::vector<Event>& v, ScanHint h) {
    int n = 0;
    for (const Event& e : v) n += e.hint == h;
    return n;
}

std::string pcap_of(const Trace& t) {
    std::ostringstream os;
    write_pcap(t, os);
    return os.str();
}
PcapReader reader_from(const std::string& bytes) {
    PcapReader r;
    r.open_stream(std::make_unique<std::istringstream>(bytes));
    return r;
}
std::vector<Event> replay(const std::string& bytes, const SourceOptions& o) {
    PcapFileSource src(reader_from(bytes), o);
    std::vector<Event> out;
    Event e;
    while (src.next(e)) out.push_back(e);
    return out;
}

}  // namespace

// ---- SYN reporting --------------------------------------------------------------------

HP_TEST(immediate_mode_reports_every_initial_syn_retransmits_included) {
    FlowTracker<> t(opts(false));
    HP_CHECK(feed(t, tcp(T, C, 40000, S, 80, f::SYN))[0].hint == ScanHint::SYN_ONLY);
    HP_CHECK(feed(t, tcp(T + 1000000, C, 40000, S, 80, f::SYN))[0].hint == ScanHint::SYN_ONLY);  // retransmit
    HP_CHECK(feed(t, tcp(T + 1000300, S, 80, C, 40000, f::SYN | f::ACK))[0].hint == ScanHint::NONE);
    HP_CHECK(feed(t, tcp(T + 1000600, C, 40000, S, 80, f::ACK))[0].hint == ScanHint::NONE);
    HP_CHECK_EQ(t.stats().flows_created, 1u);  // still one flow, however many SYNs it sent
    HP_CHECK(flush(t).empty());
    // The server's SYN (simultaneous open / odd reply direction) is never hinted.
    FlowTracker<> u(opts(false));
    feed(u, tcp(T, C, 40000, S, 80, f::SYN));
    HP_CHECK(feed(u, tcp(T + 500, S, 80, C, 40000, f::SYN))[0].hint == ScanHint::NONE);
}

HP_TEST(resolved_mode_does_not_count_retransmits) {
    FlowTracker<> t(opts(true));
    for (int i = 0; i < 5; ++i) HP_CHECK(feed(t, tcp(T + i * 1000, C, 40000, S, 80, f::SYN))[0].hint == ScanHint::NONE);
    const std::vector<Event> out = flush(t);
    HP_CHECK_EQ(out.size(), 1u);  // five SYNs, one failed flow, one event
    HP_CHECK(out[0].hint == ScanHint::SYN_ONLY);
}

HP_TEST(resolved_mode_server_rst_reports_the_syn) {
    FlowTracker<> t(opts(true));
    HP_CHECK(feed(t, tcp(T, C, 40000, S, 22, f::SYN))[0].hint == ScanHint::NONE);  // deferred
    const std::vector<Event> out = feed(t, tcp(T + 5000, S, 22, C, 40000, f::RST | f::ACK));
    HP_CHECK_EQ(out.size(), 2u);
    HP_CHECK(out[0].hint == ScanHint::NONE);  // the RST itself, from the responder
    HP_CHECK(out[0].src == S);
    HP_CHECK(out[1].hint == ScanHint::SYN_ONLY);  // synthesized
    HP_CHECK(out[1].src == C && out[1].dst == S);
    HP_CHECK_EQ(out[1].dport, 22);
    HP_CHECK_EQ(out[1].sport, 40000);
    HP_CHECK_EQ(out[1].ts, T + 5000);
    HP_CHECK_EQ(out[1].aux, 5u);  // delay in ms
    HP_CHECK_EQ(t.stats().syn_resolved_rst, 1u);
    HP_CHECK(flush(t).empty());  // owed once, paid once
}

HP_TEST(resolved_mode_completed_handshake_is_never_reported) {
    FlowTracker<> t(opts(true));
    std::vector<Event> all;
    auto grab = [&all](std::vector<Event> v) { all.insert(all.end(), v.begin(), v.end()); };
    grab(feed(t, tcp(T, C, 40000, S, 80, f::SYN)));
    grab(feed(t, tcp(T + 300, S, 80, C, 40000, f::SYN | f::ACK)));
    grab(feed(t, tcp(T + 600, C, 40000, S, 80, f::ACK)));
    grab(feed(t, tcp(T + 2600, C, 40000, S, 80, f::PSH | f::ACK, 100)));
    grab(feed(t, tcp(T + 9000, C, 40000, S, 80, f::FIN | f::ACK)));
    grab(flush(t));
    HP_CHECK_EQ(count_hint(all, ScanHint::SYN_ONLY), 0);
    HP_CHECK_EQ(count_hint(all, ScanHint::CONNECT), 0);
}

HP_TEST(resolved_mode_client_rst_after_synack_reports_the_syn) {
    FlowTracker<> t(opts(true));
    feed(t, tcp(T, C, 40000, S, 80, f::SYN));
    feed(t, tcp(T + 300, S, 80, C, 40000, f::SYN | f::ACK));
    const std::vector<Event> out = feed(t, tcp(T + 700, C, 40000, S, 80, f::RST));
    HP_CHECK_EQ(out.size(), 2u);
    HP_CHECK(out[0].hint == ScanHint::NONE);
    HP_CHECK(out[1].hint == ScanHint::SYN_ONLY);
    HP_CHECK_EQ(out[1].ts, T + 700);
    HP_CHECK_EQ(t.stats().syn_resolved_client_rst, 1u);
}

HP_TEST(resolved_mode_timeout_is_released_before_the_later_packet) {
    FlowTracker<> t(opts(true));
    feed(t, tcp(T, C, 40000, S, 80, f::SYN));  // filtered: nobody answers
    const std::vector<Event> out = feed(t, echo(T + 31 * kUsPerSec));
    HP_CHECK_EQ(out.size(), 2u);
    HP_CHECK(out[0].hint == ScanHint::SYN_ONLY);
    HP_CHECK_EQ(out[0].ts, T + 30 * kUsPerSec);  // stamped at its deadline, not at the packet
    HP_CHECK_EQ(out[0].aux, 30000u);
    HP_CHECK(out[1].proto == Proto::ICMP);
    HP_CHECK(out[0].ts <= out[1].ts);
    HP_CHECK_EQ(t.stats().syn_resolved_timeout, 1u);
}

HP_TEST(flush_lets_pending_timers_expire) {
    FlowTracker<> t(opts(true));
    feed(t, tcp(T, C, 40000, S, 80, f::SYN));
    const std::vector<Event> out = flush(t);
    HP_CHECK_EQ(out.size(), 1u);
    HP_CHECK(out[0].hint == ScanHint::SYN_ONLY);
    HP_CHECK_EQ(out[0].ts, T + 30 * kUsPerSec);
    HP_CHECK(flush(t).empty());
}

HP_TEST(icmp_unreachable_resolves_a_syn_only_for_the_real_initiator) {
    FlowTracker<> t(opts(true));
    feed(t, tcp(T, C, 40000, S, 80, f::SYN));
    // The quote is a packet the *server* sent (same flow key, wrong direction): not the initiator's
    // probe failing, so nothing is resolved.
    std::vector<Event> out = feed(t, unreach(T + 1000, C, S, 3, Proto::TCP, S, 80, C, 40000));
    HP_CHECK_EQ(out.size(), 1u);
    // A quote about an unrelated sender matches no flow at all.
    out = feed(t, unreach(T + 2000, S, C, 13, Proto::TCP, make_ipv4(10, 7, 7, 7), 40000, S, 80));
    HP_CHECK_EQ(out.size(), 1u);
    out = feed(t, unreach(T + 3000, S, C, 13, Proto::TCP, C, 40000, S, 80));
    HP_CHECK_EQ(out.size(), 2u);
    HP_CHECK(out[1].hint == ScanHint::SYN_ONLY);
    HP_CHECK(out[1].src == C);
    HP_CHECK_EQ(out[1].aux, 3u);
    HP_CHECK_EQ(t.stats().syn_resolved_icmp, 1u);
}

// ---- CONNECT ---------------------------------------------------------------------------

HP_TEST(connect_hint_on_initiator_close_without_payload) {
    {
        FlowTracker<> t(opts());
        const TimeUs h = handshake(t, T);
        const std::vector<Event> out = feed(t, tcp(h + 300, C, 40000, S, 80, f::RST | f::ACK));
        HP_CHECK(out[0].hint == ScanHint::CONNECT);
        HP_CHECK_EQ(t.stats().connect_hints, 1u);
    }
    {
        FlowTracker<> t(opts());
        const TimeUs h = handshake(t, T);
        HP_CHECK(feed(t, tcp(h + 300, C, 40000, S, 80, f::FIN | f::ACK))[0].hint == ScanHint::CONNECT);
    }
    {  // the client sent data: an ordinary request, not a connect probe
        FlowTracker<> t(opts());
        const TimeUs h = handshake(t, T);
        feed(t, tcp(h + 300, C, 40000, S, 80, f::PSH | f::ACK, 80));
        HP_CHECK(feed(t, tcp(h + 900, C, 40000, S, 80, f::FIN | f::ACK))[0].hint == ScanHint::NONE);
    }
    {  // same for an abortive close after sending data
        FlowTracker<> t(opts());
        const TimeUs h = handshake(t, T);
        feed(t, tcp(h + 300, C, 40000, S, 80, f::PSH | f::ACK, 80));
        HP_CHECK(feed(t, tcp(h + 900, C, 40000, S, 80, f::RST | f::ACK))[0].hint == ScanHint::NONE);
        HP_CHECK_EQ(t.stats().connect_hints, 0u);
    }
    {  // the server closed first: not the initiator's doing
        FlowTracker<> t(opts());
        const TimeUs h = handshake(t, T);
        HP_CHECK(feed(t, tcp(h + 300, S, 80, C, 40000, f::FIN | f::ACK))[0].hint == ScanHint::NONE);
        HP_CHECK(feed(t, tcp(h + 600, C, 40000, S, 80, f::FIN | f::ACK))[0].hint == ScanHint::NONE);
    }
    {  // an incomplete handshake is a SYN matter, never CONNECT
        FlowTracker<> t(opts());
        feed(t, tcp(T, C, 40000, S, 80, f::SYN));
        HP_CHECK(feed(t, tcp(T + 500, C, 40000, S, 80, f::RST))[0].hint == ScanHint::NONE);
    }
}

// ---- ACK ---------------------------------------------------------------------------------

HP_TEST(ack_hint_needs_no_flow_and_respects_warmup) {
    FlowTracker<> t(opts(false, 30 * kUsPerSec));
    feed(t, echo(T));  // trace starts here
    HP_CHECK(feed(t, tcp(T + 10 * kUsPerSec, C, 50000, S, 80, f::ACK))[0].hint == ScanHint::NONE);  // warm-up
    const TimeUs late = T + 40 * kUsPerSec;
    HP_CHECK(feed(t, tcp(late, C, 50001, S, 80, f::ACK))[0].hint == ScanHint::ACK);
    HP_CHECK(feed(t, tcp(late + 1000, C, 50001, S, 80, f::ACK))[0].hint == ScanHint::NONE);   // now a known flow
    HP_CHECK(feed(t, tcp(late + 2000, S, 80, C, 50001, f::RST))[0].hint == ScanHint::NONE);   // the answer
    HP_CHECK_EQ(t.stats().ack_hints, 1u);
}

HP_TEST(acks_inside_tracked_and_just_closed_flows_are_not_hinted) {
    FlowTracker<> t(opts());
    const TimeUs h = handshake(t, T);
    HP_CHECK(feed(t, tcp(h + 100, C, 40000, S, 80, f::ACK))[0].hint == ScanHint::NONE);
    feed(t, tcp(h + 200, C, 40000, S, 80, f::FIN | f::PSH | f::ACK, 10));
    feed(t, tcp(h + 300, S, 80, C, 40000, f::FIN | f::ACK));
    // The closing handshake's last ACK arrives after the flow is CLOSED but still lingering.
    HP_CHECK(feed(t, tcp(h + 400, C, 40000, S, 80, f::ACK))[0].hint == ScanHint::NONE);
    HP_CHECK_EQ(t.stats().ack_hints, 0u);
    // PSH|ACK with no flow is mid-stream data, not an ACK probe.
    HP_CHECK(feed(t, tcp(h + 500, C, 41000, S, 80, f::PSH | f::ACK, 5))[0].hint == ScanHint::NONE);
}

HP_TEST(idle_flow_expires_and_a_later_ack_is_hinted) {
    FlowTracker<> t(opts());
    const TimeUs h = handshake(t, T);
    HP_CHECK(feed(t, tcp(h + 100 * kUsPerSec, C, 40000, S, 80, f::ACK))[0].hint == ScanHint::NONE);  // still alive
    HP_CHECK(feed(t, tcp(h + 500 * kUsPerSec, C, 40000, S, 80, f::ACK))[0].hint == ScanHint::ACK);   // 400 s of silence
}

// ---- stateless hints and the initiator rule -------------------------------------------------

HP_TEST(stateless_hints_and_responder_silence) {
    FlowTracker<> t(opts());
    HP_CHECK(feed(t, tcp(T, C, 40000, S, 80, f::FIN))[0].hint == ScanHint::FIN);
    HP_CHECK(feed(t, tcp(T + 1, C, 40001, S, 80, 0))[0].hint == ScanHint::NULL_SCAN);
    HP_CHECK(feed(t, tcp(T + 2, C, 40002, S, 80, f::FIN | f::PSH | f::URG))[0].hint == ScanHint::XMAS);
    HP_CHECK(feed(t, tcp(T + 3, S, 80, C, 40000, f::RST | f::ACK))[0].hint == ScanHint::NONE);
    // On a tracked flow, odd flags from the responder side are still never hinted.
    FlowTracker<> u(opts());
    handshake(u, T);
    HP_CHECK(feed(u, tcp(T + 1000, S, 80, C, 40000, 0))[0].hint == ScanHint::NONE);
    HP_CHECK(feed(u, tcp(T + 1100, C, 40000, S, 80, 0))[0].hint == ScanHint::NULL_SCAN);
}

HP_TEST(tuple_reuse_after_close_starts_a_new_flow) {
    FlowTracker<> t(opts(false));
    feed(t, tcp(T, C, 40000, S, 80, f::SYN));
    feed(t, tcp(T + 300, S, 80, C, 40000, f::RST | f::ACK));
    HP_CHECK(feed(t, tcp(T + 5000, C, 40000, S, 80, f::SYN))[0].hint == ScanHint::SYN_ONLY);  // within the linger
    HP_CHECK_EQ(t.stats().flows_created, 2u);
}

HP_TEST(full_table_falls_back_to_reporting_the_syn_now) {
    TrackerOptions o = opts(true);
    o.max_flows = 2;
    FlowTracker<> t(o);
    HP_CHECK(feed(t, tcp(T, C, 40000, S, 80, f::SYN))[0].hint == ScanHint::NONE);
    HP_CHECK(feed(t, tcp(T + 1, C, 40001, S, 80, f::SYN))[0].hint == ScanHint::NONE);
    HP_CHECK(feed(t, tcp(T + 2, C, 40002, S, 80, f::SYN))[0].hint == ScanHint::SYN_ONLY);  // cannot track it
    HP_CHECK_EQ(t.stats().untracked, 1u);
    HP_CHECK_EQ(t.flows(), 2u);
}

// ---- UDP ---------------------------------------------------------------------------------------

HP_TEST(udp_exchange_is_quiet_and_unanswered_probe_is_reported) {
    FlowTracker<> t(opts());
    const Ipv4 dns = make_ipv4(10, 0, 0, 53);
    feed(t, udp(T, C, 5353, dns, 53));
    feed(t, udp(T + 800, dns, 53, C, 5353));  // answered
    HP_CHECK(flush(t).empty());

    FlowTracker<> u(opts());
    feed(u, udp(T, C, 6000, S, 1234));  // nobody answers
    const std::vector<Event> out = feed(u, echo(T + 6 * kUsPerSec));
    HP_CHECK_EQ(out.size(), 2u);
    HP_CHECK(out[0].hint == ScanHint::UDP_PROBE);
    HP_CHECK(out[0].proto == Proto::UDP);
    HP_CHECK(out[0].src == C && out[0].dst == S);
    HP_CHECK_EQ(out[0].dport, 1234);
    HP_CHECK_EQ(out[0].ts, T + 5 * kUsPerSec);
    HP_CHECK_EQ(out[0].aux, 5000u);
}

HP_TEST(udp_port_unreachable_reports_immediately_and_only_once) {
    FlowTracker<> t(opts());
    feed(t, udp(T, C, 6000, S, 1234));
    const std::vector<Event> out = feed(t, unreach(T + 300, S, C, 3, Proto::UDP, C, 6000, S, 1234));
    HP_CHECK_EQ(out.size(), 2u);
    HP_CHECK(out[1].hint == ScanHint::UDP_PROBE);
    HP_CHECK_EQ(out[1].ts, T + 300);
    HP_CHECK(flush(t).empty());  // the timeout does not report it a second time
    // Host unreachable (code 1) says nothing about the port: no UDP_PROBE from the ICMP itself.
    FlowTracker<> u(opts());
    feed(u, udp(T, C, 6000, S, 1234));
    HP_CHECK_EQ(feed(u, unreach(T + 300, S, C, 1, Proto::UDP, C, 6000, S, 1234)).size(), 1u);
}

HP_TEST(udp_to_group_addresses_and_their_unicast_answers_are_not_probes) {
    FlowTracker<> t(opts());
    feed(t, echo(T));
    const Ipv4 pc = make_ipv4(192, 168, 18, 28), tv = make_ipv4(192, 168, 18, 40);
    feed(t, udp(T + 1000, pc, 5353, make_ipv4(224, 0, 0, 251), 5353));     // mDNS
    feed(t, udp(T + 2000, pc, 137, make_ipv4(192, 168, 18, 255), 137));     // NetBIOS name query
    feed(t, udp(T + 3000, make_ipv4(0, 0, 0, 0), 68, make_ipv4(255, 255, 255, 255), 67));  // DHCP
    feed(t, udp(T + 4000, pc, 50000, make_ipv4(239, 255, 255, 250), 1900));  // SSDP M-SEARCH
    feed(t, udp(T + 90000, tv, 1900, pc, 50000));                             // the TV answers directly
    HP_CHECK(flush(t).empty());
    HP_CHECK_EQ(t.stats().udp_probes, 0u);
    HP_CHECK_EQ(t.flows(), 0u);
    // A unicast packet to a recent querier, but after the UDP timeout, is new traffic again.
    FlowTracker<> u(opts());
    feed(u, echo(T));
    feed(u, udp(T + 1000, pc, 50000, make_ipv4(239, 255, 255, 250), 1900));
    feed(u, udp(T + 7 * kUsPerSec, tv, 1900, pc, 50000));
    const std::vector<Event> late = flush(u);
    HP_CHECK_EQ(late.size(), 1u);
    HP_CHECK(late[0].src == tv);
    // Group addresses never mask a real unicast UDP scan.
    FlowTracker<> v(opts());
    feed(v, udp(T, C, 6000, S, 161));
    HP_CHECK_EQ(flush(v).size(), 1u);
    HP_CHECK(is_group_address(make_ipv4(224, 0, 0, 1)) && is_group_address(make_ipv4(239, 1, 2, 3)));
    HP_CHECK(!is_group_address(make_ipv4(223, 255, 255, 254)) && !is_group_address(make_ipv4(240, 0, 0, 1)));
}

HP_TEST(udp_during_warmup_creates_no_probe) {
    FlowTracker<> t(opts(false, 30 * kUsPerSec));
    feed(t, echo(T));
    feed(t, udp(T + 5 * kUsPerSec, S, 53, C, 6000));  // a reply to a query sent before the capture began
    HP_CHECK(flush(t).empty());
}

// ---- seams and invariants -------------------------------------------------------------------------

namespace {
struct CountingTable {  // proves the table is a real template parameter
    StdFlowTable inner;
    int finds = 0, inserts = 0, erases = 0;
    Flow* find(const FlowKey& k) { ++finds; return inner.find(k); }
    Flow* insert(const FlowKey& k, const Flow& v) { ++inserts; return inner.insert(k, v); }
    bool erase(const FlowKey& k) { ++erases; return inner.erase(k); }
    std::size_t size() const { return inner.size(); }
};
}  // namespace

HP_TEST(flow_table_is_a_template_parameter) {
    FlowTracker<CountingTable> t(opts(true));
    feed(t, tcp(T, C, 40000, S, 80, f::SYN));
    feed(t, tcp(T + 300, S, 80, C, 40000, f::RST | f::ACK));
    flush(t);
    HP_CHECK_EQ(t.table().inserts, 1);
    HP_CHECK(t.table().finds >= 2);
    HP_CHECK_EQ(t.table().erases, 1);  // the lingering flow, removed by its timer
    HP_CHECK_EQ(t.flows(), 0u);
}

HP_TEST(flow_key_is_direction_independent) {
    HP_CHECK(make_flow_key(Proto::TCP, C, 40000, S, 80) == make_flow_key(Proto::TCP, S, 80, C, 40000));
    HP_CHECK(!(make_flow_key(Proto::TCP, C, 40000, S, 80) == make_flow_key(Proto::UDP, C, 40000, S, 80)));
    HP_CHECK(!(make_flow_key(Proto::TCP, C, 40000, S, 80) == make_flow_key(Proto::TCP, C, 40001, S, 80)));
    FlowKeyHash h;
    HP_CHECK(h(make_flow_key(Proto::TCP, C, 1, S, 2)) == h(make_flow_key(Proto::TCP, S, 2, C, 1)));
}

HP_TEST(options_from_config) {
    Config cfg;
    cfg.parse(
        "wire.syn_hint_mode = resolved\nwire.half_open_timeout_s = 7\nwire.udp_timeout_s = 2\n"
        "wire.flow_idle_timeout_s = 60\nwire.closed_linger_s = 3\nwire.warmup_s = 11\nwire.max_flows = 5\n");
    const TrackerOptions o = TrackerOptions::from_config(cfg);
    HP_CHECK(o.syn_resolved);
    HP_CHECK_EQ(o.half_open_us, 7 * kUsPerSec);
    HP_CHECK_EQ(o.udp_wait_us, 2 * kUsPerSec);
    HP_CHECK_EQ(o.idle_us, 60 * kUsPerSec);
    HP_CHECK_EQ(o.linger_us, 3 * kUsPerSec);
    HP_CHECK_EQ(o.warmup_us, 11 * kUsPerSec);
    HP_CHECK_EQ(o.max_flows, 5u);
    Config empty;
    const TrackerOptions d = TrackerOptions::from_config(empty);  // defaults match the config file
    HP_CHECK(!d.syn_resolved);
    HP_CHECK_EQ(d.half_open_us, 30 * kUsPerSec);
    HP_CHECK_EQ(d.warmup_us, 30 * kUsPerSec);
}

HP_TEST(random_traffic_keeps_time_order_and_never_crashes) {
    std::uint32_t s = 2024;
    auto rnd = [&s]() { s ^= s << 13; s ^= s >> 17; s ^= s << 5; return s; };
    const std::uint8_t flagset[] = {f::SYN, f::SYN | f::ACK, f::ACK, f::PSH | f::ACK, f::FIN | f::ACK, f::RST,
                                    f::RST | f::ACK, f::FIN, 0, f::FIN | f::PSH | f::URG};
    for (int resolved = 0; resolved < 2; ++resolved) {
        TrackerOptions o = opts(resolved == 1, 5 * kUsPerSec);
        o.max_flows = 40;  // small, so the capacity path runs too
        FlowTracker<> t(o);
        std::vector<Event> all;
        TimeUs now = T;
        for (int i = 0; i < 30000; ++i) {
            now += rnd() % 4 == 0 ? (rnd() % 40) * kUsPerSec : rnd() % 2000;
            const Ipv4 a = make_ipv4(10, 0, 0, static_cast<unsigned>(1 + rnd() % 4));
            const Ipv4 b = make_ipv4(10, 0, 1, static_cast<unsigned>(1 + rnd() % 3));
            const std::uint16_t pa = static_cast<std::uint16_t>(1000 + rnd() % 6), pb = static_cast<std::uint16_t>(80 + rnd() % 3);
            PacketInfo p;
            switch (rnd() % 6) {
                case 0: p = udp(now, a, pa, b, pb); break;
                case 1: p = udp(now, b, pb, a, pa); break;
                case 2: p = unreach(now, b, a, static_cast<std::uint8_t>(rnd() % 14), rnd() % 2 ? Proto::TCP : Proto::UDP, a, pa, b, pb); break;
                case 3: p = tcp(now, b, pb, a, pa, flagset[rnd() % 10], static_cast<std::uint16_t>(rnd() % 3 ? 0 : 20)); break;
                default: p = tcp(now, a, pa, b, pb, flagset[rnd() % 10], static_cast<std::uint16_t>(rnd() % 3 ? 0 : 20)); break;
            }
            std::vector<Event> out;
            t.on_packet(p, out);
            all.insert(all.end(), out.begin(), out.end());
        }
        std::vector<Event> tail;
        t.flush(tail);
        all.insert(all.end(), tail.begin(), tail.end());
        for (std::size_t i = 1; i < all.size(); ++i) HP_CHECK(all[i - 1].ts <= all[i].ts);
        HP_CHECK(all.size() > 1000);
        HP_CHECK(t.flows() <= 40u);
    }
}

// ---- through PcapFileSource -----------------------------------------------------------------------------

HP_TEST(source_emits_events_in_time_order_around_malformed_packets) {
    // A SYN whose handshake times out at +30 s, then a broken packet at +31 s.
    std::vector<TracePacket> pk;
    pk.push_back({T, build_tcp_packet(C, S, 40000, 80, f::SYN, 1, 0)});
    Bytes cut = build_tcp_packet(C, S, 40001, 80, f::SYN, 1, 0);
    cut.resize(14 + 20 + 6);
    pk.push_back({T + 31 * kUsPerSec, cut});
    Trace tr;
    tr.packets = pk;
    SourceOptions o;
    o.tracker = opts(true);
    const std::vector<Event> ev = replay(pcap_of(tr), o);
    HP_CHECK_EQ(ev.size(), 3u);
    HP_CHECK(ev[0].hint == ScanHint::NONE);       // the deferred SYN
    HP_CHECK(ev[1].hint == ScanHint::SYN_ONLY);   // its timeout, stamped T+30s
    HP_CHECK_EQ(ev[1].ts, T + 30 * kUsPerSec);
    HP_CHECK(ev[2].hint == ScanHint::MALFORMED);  // after it, not before
}

HP_TEST(source_mvp_trace_hint_counts) {
    const Trace tr = make_mvp_trace(1);
    SourceOptions o;  // tracker on, immediate
    const std::vector<Event> ev = replay(pcap_of(tr), o);
    std::map<ScanHint, int> n;
    for (const Event& e : ev) ++n[e.hint];
    HP_CHECK_EQ(n[ScanHint::SYN_ONLY], 6 + 25 + kScanPorts);  // six web flows, the sweep, the connect scan
    HP_CHECK_EQ(n[ScanHint::CONNECT], kScanPorts);
    HP_CHECK_EQ(n[ScanHint::UDP_PROBE], 0);  // benign DNS is answered
    HP_CHECK_EQ(n[ScanHint::ACK], 0);
    HP_CHECK_EQ(n[ScanHint::MALFORMED], 0);
    for (std::size_t i = 1; i < ev.size(); ++i) HP_CHECK(ev[i - 1].ts <= ev[i].ts);
}

namespace {
struct Outcome {
    std::map<std::uint32_t, TimeUs> flagged;
    std::map<ScanHint, int> hints;
};
Outcome run_mock(const Trace& tr, const SourceOptions& o) {
    Outcome r;
    ThresholdDetector det({}, 10);
    for (const Event& e : replay(pcap_of(tr), o)) {
        ++r.hints[e.hint];
        if (e.hint == ScanHint::NONE) continue;  // the real engine ignores NONE too
        if (det.on_event(e).action != Action::ALLOW && !r.flagged.count(e.src.v)) r.flagged[e.src.v] = e.ts;
    }
    return r;
}
}  // namespace

HP_TEST(compare_trace_immediate_versus_resolved) {
    const Trace tr = make_compare_trace(1);
    SourceOptions imm, res;
    res.tracker.syn_resolved = true;
    const Outcome a = run_mock(tr, imm), b = run_mock(tr, res);

    for (const TruthRow& r : tr.truth) {
        // The mock detector only counts distinct ports; bad-flag scans and the single-port SYN burst
        // are judged by the real engine in test_engine_integration.cpp. Their hints are counted below.
        if (r.cls == "fin_scan" || r.cls == "null_scan" || r.cls == "xmas_scan" || r.cls == "syn_burst" ||
            r.cls == "brute_force")
            continue;
        const bool fa = a.flagged.count(r.src.v) != 0, fb = b.flagged.count(r.src.v) != 0;
        if (r.is_attack()) {
            HP_CHECK(fa);  // every attack is caught in both modes
            HP_CHECK(fb);
        } else if (r.cls == "benign_multiport") {
            HP_CHECK(fa);   // immediate: twelve completed connections look like a sweep
            HP_CHECK(!fb);  // resolved: nothing failed, so nothing is reported
        } else {
            HP_CHECK(!fa);
            HP_CHECK(!fb);
        }
        if (r.src == make_ipv4(10, 0, 0, 68)) {  // the filtered sweep (class syn_sweep, the drop is in the network)
            HP_CHECK(a.flagged.at(r.src.v) - r.start < 5 * kUsPerSec);    // immediate: ~0.9 s
            HP_CHECK(b.flagged.at(r.src.v) - r.start >= 30 * kUsPerSec);  // resolved: waits out the timeout
        }
        if (r.src == make_ipv4(10, 0, 0, 66)) HP_CHECK(b.flagged.at(r.src.v) - r.start < 5 * kUsPerSec);  // RSTs resolve it fast
    }
    HP_CHECK_EQ(a.hints.at(ScanHint::SYN_ONLY), 3 + 12 + 25 + kScanPorts + 25 + kBurstSyns + 1 + 25);  // web, multiport, sweep, connect, filtered, burst, ftp, slow sweep
    HP_CHECK_EQ(b.hints.at(ScanHint::SYN_ONLY), 25 + 25 + kBurstSyns + 25);  // only SYNs that never completed (sweep, filtered sweep, burst, slow sweep)
    for (const Outcome* o : {&a, &b}) {
        HP_CHECK_EQ(o->hints.at(ScanHint::CONNECT), kScanPorts);
        HP_CHECK_EQ(o->hints.at(ScanHint::ACK), kScanPorts);
        HP_CHECK_EQ(o->hints.at(ScanHint::UDP_PROBE), kScanPorts);
        HP_CHECK_EQ(o->hints.at(ScanHint::FIN), 6);
        HP_CHECK_EQ(o->hints.at(ScanHint::NULL_SCAN), 6);
        HP_CHECK_EQ(o->hints.at(ScanHint::XMAS), 6);
    }
}

// Split A's contract: every event whose dport is a trap port fires TRAP_HIT, whatever its hint, so
// benign traffic (clients, servers, replies) must never touch one.
HP_TEST(benign_traffic_never_touches_a_trap_port) {
    const std::set<std::uint16_t> traps = {2222, 2323, 3306, 5432, 8000, 8001};
    for (const Trace& tr : {make_mvp_trace(1), make_compare_trace(1), make_compare_trace(9)}) {
        std::set<std::uint32_t> attackers;
        for (const TruthRow& r : tr.truth)
            if (r.is_attack()) attackers.insert(r.src.v);
        for (bool resolved : {false, true}) {
            SourceOptions o;
            o.tracker.syn_resolved = resolved;
            for (const Event& e : replay(pcap_of(tr), o))
                if (!attackers.count(e.src.v)) HP_CHECK(!traps.count(e.dport));
        }
    }
}

HP_TEST(trace_classes_match_the_frozen_ground_truth_schema) {
    const std::set<std::string> allowed = {"benign_web", "benign_dns", "benign_ping", "benign_multiport", "syn_sweep",
                                           "connect_scan", "fin_scan", "null_scan", "xmas_scan", "ack_scan", "udp_scan",
                                           "syn_burst", "brute_force"};
    for (const Trace& tr : {make_mvp_trace(1), make_compare_trace(1)})
        for (const TruthRow& r : tr.truth) HP_CHECK(allowed.count(r.cls) == 1);
}

HP_TEST(events_stay_non_decreasing_when_the_capture_is_not) {
    std::vector<TracePacket> pk;
    pk.push_back({T + 2000, build_icmp_echo(C, S, false, 1, 1)});
    pk.push_back({T + 1000, build_icmp_echo(C, S, false, 1, 2)});  // older than its predecessor
    pk.push_back({T + 3000, build_icmp_echo(C, S, false, 1, 3)});
    Trace tr;
    tr.packets = pk;
    PcapFileSource src(reader_from(pcap_of(tr)), SourceOptions{});
    std::vector<Event> ev;
    Event e;
    while (src.next(e)) ev.push_back(e);
    HP_CHECK_EQ(ev.size(), 3u);
    for (std::size_t i = 1; i < ev.size(); ++i) HP_CHECK(ev[i - 1].ts <= ev[i].ts);
    HP_CHECK_EQ(ev[1].ts, T + 2000);
    HP_CHECK_EQ(src.stats().ts_clamped, 1u);
}

// ---- FTP failed logins -> AUTH_ATTEMPT ----------------------------------------------------------

namespace {
std::vector<Event> ftp_events(const Trace& tr, std::vector<std::uint16_t> ports = {21, 2121}) {
    SourceOptions o;
    o.ftp_ports = std::move(ports);
    std::vector<Event> out;
    for (const Event& e : replay(pcap_of(tr), o))
        if (e.kind == EventKind::AUTH_ATTEMPT) out.push_back(e);
    return out;
}
}  // namespace

HP_TEST(ftp_line_helpers) {
    auto code = [](const char* l) { return ftp::final_reply_code(reinterpret_cast<const std::uint8_t*>(l), std::strlen(l)); };
    auto pass = [](const char* l) { return ftp::is_pass_command(reinterpret_cast<const std::uint8_t*>(l), std::strlen(l)); };
    HP_CHECK_EQ(code("530 Login incorrect."), 530);
    HP_CHECK_EQ(code("230 ok"), 230);
    HP_CHECK_EQ(code("530-first line of a multi-line reply"), -1);
    HP_CHECK_EQ(code("53 short"), -1);
    HP_CHECK_EQ(code("5a0 x"), -1);
    HP_CHECK(pass("PASS hunter2"));
    HP_CHECK(pass("pass hunter2"));
    HP_CHECK(pass("PASS"));
    HP_CHECK(!pass("PASSWORD x"));
    HP_CHECK(!pass("USER admin"));
    std::vector<std::string> lines;
    const char* text = "220-hello\r\n220 ready\r\nlast";
    ftp::for_each_line(reinterpret_cast<const std::uint8_t*>(text), std::strlen(text),
                       [&lines](const std::uint8_t* l, std::size_t n) { lines.emplace_back(reinterpret_cast<const char*>(l), n); });
    HP_CHECK_EQ(lines.size(), 3u);
    HP_CHECK(lines[0] == "220-hello" && lines[1] == "220 ready" && lines[2] == "last");
}

HP_TEST(ftp_bruteforce_becomes_numbered_auth_attempts) {
    TraceBuilder b(4);
    const Ipv4 atk = make_ipv4(10, 0, 0, 75);
    b.add_ftp_bruteforce(atk, S, T, 6, 1500000);
    const std::vector<Event> a = ftp_events(b.finish());
    HP_CHECK_EQ(a.size(), 6u);
    for (std::size_t i = 0; i < a.size(); ++i) {
        HP_CHECK(a[i].src == atk);  // the client, not the server that sent the 530
        HP_CHECK(a[i].dst == S);
        HP_CHECK_EQ(a[i].dport, 21);
        HP_CHECK_EQ(a[i].aux, static_cast<std::uint32_t>(i + 1));
        HP_CHECK(a[i].hint == ScanHint::NONE);
    }
}

HP_TEST(ftp_530_without_a_pass_and_successful_logins_are_not_attempts) {
    TraceBuilder b(4);
    b.add_ftp_login(C, S, T, 1);  // one typo, then 230: exactly one failed login
    HP_CHECK_EQ(ftp_events(b.finish()).size(), 1u);
    TraceBuilder ok(4);
    ok.add_ftp_login(C, S, T, 0);  // logs in first time
    HP_CHECK(ftp_events(ok.finish()).empty());
    // A scanner sending commands before logging in gets 530 too; no PASS, so no attempt.
    Trace tr;
    tr.packets.push_back({T, build_tcp_packet(C, S, 40000, 21, f::PSH | f::ACK, 1, 1, Bytes{'L', 'I', 'S', 'T', '\r', '\n'})});
    const std::string r = "530 Please login with USER and PASS.\r\n";
    tr.packets.push_back({T + 1000, build_tcp_packet(S, C, 21, 40000, f::PSH | f::ACK, 1, 7, Bytes(r.begin(), r.end()))});
    HP_CHECK(ftp_events(tr).empty());
    // After one failed login the client sends LIST and gets "530 Please login" again: that answers
    // LIST, not a password, so it is still exactly one attempt.
    auto bytes = [](const std::string& x) { return Bytes(x.begin(), x.end()); };
    Trace t2;
    t2.packets.push_back({T, build_tcp_packet(C, S, 40001, 21, f::PSH | f::ACK, 1, 1, bytes("PASS guess\r\n"))});
    t2.packets.push_back({T + 1000, build_tcp_packet(S, C, 21, 40001, f::PSH | f::ACK, 1, 13, bytes("530 Login incorrect.\r\n"))});
    t2.packets.push_back({T + 2000, build_tcp_packet(C, S, 40001, 21, f::PSH | f::ACK, 13, 23, bytes("LIST\r\n"))});
    t2.packets.push_back({T + 3000, build_tcp_packet(S, C, 21, 40001, f::PSH | f::ACK, 23, 19, bytes("530 Please login with USER and PASS.\r\n"))});
    HP_CHECK_EQ(ftp_events(t2).size(), 1u);
}

HP_TEST(ftp_ports_are_configurable) {
    TraceBuilder b(4);
    b.add_ftp_bruteforce(C, S, T, 3, 1000000, 2121);  // the decoy's port
    const Trace tr = b.finish();
    HP_CHECK_EQ(ftp_events(tr).size(), 3u);
    HP_CHECK(ftp_events(tr, {21}).empty());  // 2121 not watched
    HP_CHECK(ftp_events(tr, {}).empty());    // watcher off
    Config cfg;
    cfg.parse("wire.ftp_ports = 21, 990\n");
    const SourceOptions o = SourceOptions::from_config(cfg);
    HP_CHECK(o.ftp_ports.size() == 2 && o.ftp_ports[1] == 990);
    HP_CHECK(SourceOptions::from_config(Config{}).ftp_ports.size() == 2);  // default 21, 2121
}

HP_TEST(tracker_can_be_switched_off) {
    const Trace tr = make_compare_trace(1);
    SourceOptions o;
    o.use_tracker = false;
    const Outcome r = run_mock(tr, o);
    HP_CHECK_EQ(r.hints.at(ScanHint::SYN_ONLY), 3 + 12 + 25 + kScanPorts + 25 + kBurstSyns + 1 + 25);  // every SYN, as in the MVP
    HP_CHECK_EQ(r.hints.count(ScanHint::CONNECT), 0u);
    HP_CHECK_EQ(r.hints.count(ScanHint::ACK), 0u);
    HP_CHECK_EQ(r.hints.count(ScanHint::UDP_PROBE), 0u);
}

HP_TEST_MAIN()
