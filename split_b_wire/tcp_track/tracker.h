#pragma once
// FlowTracker: per-flow TCP/UDP state that turns raw packets into hinted Events.
//
// What it adds over the stateless classifier:
//   SYN_ONLY   immediate mode: every initial SYN from the initiator, retransmits included (the
//                              Split A contract: a retransmit adds to the SYN rate but, the engine
//                              counting distinct ports, not to the port sweep). Counting a flow only
//                              once would let a fixed-source-port SYN flood through unnoticed.
//              resolved mode : the SYN itself is NONE; one SYN_ONLY event is synthesized per flow
//                              whose handshake never completes (server RST, ICMP unreachable,
//                              client RST after the SYN-ACK, or half-open timeout). One event per
//                              flow, so a flood that reuses one 4-tuple is not caught in this mode.
//   CONNECT    handshake completed, then the initiator closes (FIN or RST) having sent no payload.
//   ACK        pure ACK with no matching flow, ignored for the first warmup seconds of the trace.
//   UDP_PROBE  UDP flow that drew ICMP port-unreachable, or no reply within the UDP timeout.
//              Never for packets to broadcast/multicast addresses (mDNS, SSDP, NetBIOS announce
//              and nobody answers the flow), nor for unicast answers to such a query (an SSDP
//              device replying straight to the searcher).
//   FIN/NULL/XMAS stay stateless. Hints go only on packets from the flow initiator.
//
// Synthesized events carry the resolution time in ts, the initiator as src, the probed port in
// dport and the delay in milliseconds in aux. They are released in time order, before any later
// packet's own event, so a detector always sees non-decreasing timestamps.
//
// The flow table and the timer heap are template parameters (the seam with Split A's HashTable and
// MinHeap, switched on by HP_OWN_DS; see core_ds.h). A Heap<T> needs push, top, pop and empty, with
// the smallest T on top. A Table must be default-constructible and provide:
//     Flow* find(const FlowKey&);                       // nullptr when absent
//     Flow* insert(const FlowKey&, const Flow&);        // insert or overwrite, returns the stored flow
//     bool  erase(const FlowKey&);
//     std::size_t size() const;
// The tracker never keeps a Flow* across an insert (open-addressing tables may move entries).
#include <algorithm>
#include <functional>
#include <cstddef>
#include <cstdint>
#include <queue>
#include <unordered_map>
#include <vector>

#include "common/config.h"
#include "common/event.h"
#include "common/types.h"
#include "tcp_track/classify.h"

namespace hp {
namespace wire {

// ---- configuration ------------------------------------------------------------------

struct TrackerOptions {
    bool syn_resolved = false;                  // wire.syn_hint_mode = resolved
    TimeUs half_open_us = 30 * kUsPerSec;       // wire.half_open_timeout_s
    TimeUs udp_wait_us = 5 * kUsPerSec;         // wire.udp_timeout_s
    TimeUs idle_us = 300 * kUsPerSec;           // wire.flow_idle_timeout_s
    TimeUs linger_us = 10 * kUsPerSec;          // wire.closed_linger_s: finished flows absorb stragglers
    TimeUs warmup_us = 30 * kUsPerSec;          // wire.warmup_s
    std::size_t max_flows = 100000;             // wire.max_flows

    static TrackerOptions from_config(const Config& cfg) {
        TrackerOptions o;
        auto secs = [&cfg](const char* key, TimeUs dflt) {
            const long long v = cfg.get_int(key, static_cast<long long>(dflt / kUsPerSec));
            return static_cast<TimeUs>(v < 0 ? 0 : v) * kUsPerSec;
        };
        o.syn_resolved = cfg.get("wire.syn_hint_mode", "immediate") == "resolved";
        o.half_open_us = secs("wire.half_open_timeout_s", o.half_open_us);
        o.udp_wait_us = secs("wire.udp_timeout_s", o.udp_wait_us);
        o.idle_us = secs("wire.flow_idle_timeout_s", o.idle_us);
        o.linger_us = secs("wire.closed_linger_s", o.linger_us);
        o.warmup_us = secs("wire.warmup_s", o.warmup_us);
        const long long mf = cfg.get_int("wire.max_flows", static_cast<long long>(o.max_flows));
        o.max_flows = static_cast<std::size_t>(mf < 1 ? 1 : mf);
        return o;
    }
};

// What the tracker needs to know about one packet (built from a ParsedPacket).
struct PacketInfo {
    TimeUs ts = 0;
    Proto proto = Proto::OTHER;
    bool has_l4 = false;            // false for later fragments: emitted untracked
    Ipv4 src{}, dst{};
    std::uint16_t sport = 0, dport = 0;
    std::uint8_t flags = 0;         // TCP
    std::uint16_t length = 0;       // IP total length
    std::uint16_t payload_len = 0;  // L4 payload bytes
    // ICMP destination unreachable, with the packet it quotes.
    bool icmp_unreach = false;
    std::uint8_t icmp_code = 0;
    Proto inner_proto = Proto::OTHER;
    Ipv4 inner_src{}, inner_dst{};
    std::uint16_t inner_sport = 0, inner_dport = 0;
};

// Destinations that never answer in the same flow: multicast 224.0.0.0/4, limited broadcast
// 255.255.255.255, and (heuristic) an address ending in .255, the subnet broadcast of a /24. On a
// /23 or larger network a real host can end in .255; a UDP scan of exactly that host would be missed.
inline bool is_group_address(Ipv4 a) {
    return (a.v >> 28) == 0xE || a.v == 0xFFFFFFFFu || (a.v & 0xFFu) == 0xFFu;
}

// ---- flow key and state ---------------------------------------------------------------

struct FlowKey {
    std::uint32_t ip_lo = 0, ip_hi = 0;
    std::uint16_t port_lo = 0, port_hi = 0;
    std::uint8_t proto = 0;
    bool operator==(const FlowKey& o) const {
        return ip_lo == o.ip_lo && ip_hi == o.ip_hi && port_lo == o.port_lo && port_hi == o.port_hi && proto == o.proto;
    }
};

// Direction-independent: both directions of a conversation map to the same key.
inline FlowKey make_flow_key(Proto proto, Ipv4 a, std::uint16_t pa, Ipv4 b, std::uint16_t pb) {
    FlowKey k;
    k.proto = static_cast<std::uint8_t>(proto);
    const bool a_first = a.v < b.v || (a.v == b.v && pa <= pb);
    k.ip_lo = a_first ? a.v : b.v;
    k.ip_hi = a_first ? b.v : a.v;
    k.port_lo = a_first ? pa : pb;
    k.port_hi = a_first ? pb : pa;
    return k;
}

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& k) const {
        std::uint64_t h = 1469598103934665603ull;  // FNV-1a over the key fields
        auto mix = [&h](std::uint64_t v) { h = (h ^ v) * 1099511628211ull; };
        mix(k.ip_lo);
        mix(k.ip_hi);
        mix((std::uint64_t(k.port_lo) << 16) | k.port_hi);
        mix(k.proto);
        return static_cast<std::size_t>(h);
    }
};

enum class FlowState : std::uint8_t {
    SYN_SEEN,      // initiator's SYN seen
    SYNACK_SEEN,   // responder answered SYN-ACK, handshake not yet completed
    ESTABLISHED,   // handshake done (or a mid-stream pickup)
    CLOSING,       // one side sent FIN
    CLOSED,        // finished; lingers briefly so trailing ACKs/retransmits match it
    UDP_WAIT,      // UDP packet sent, no reply yet
    UDP_OPEN       // UDP answered
};

struct Flow {
    Ipv4 init_ip{}, resp_ip{};
    std::uint16_t init_port = 0, resp_port = 0;
    Proto proto = Proto::OTHER;
    FlowState state = FlowState::SYN_SEEN;
    TimeUs first_ts = 0;   // first packet (the SYN, for TCP)
    TimeUs last_ts = 0;
    TimeUs due = 0;        // when the pending timer fires; heap entries with another due are stale
    std::uint64_t gen = 0; // distinguishes a recreated flow with the same key
    bool syn_pending = false;      // resolved mode: a SYN_ONLY is owed if the handshake fails
    bool handshake_done = false;
    bool init_payload = false;     // initiator has sent application data
    bool connect_emitted = false;
    bool fin_init = false, fin_resp = false;
};

// Default flow table: std::unordered_map behind the four-method interface above.
class StdFlowTable {
public:
    Flow* find(const FlowKey& k) {
        auto it = m_.find(k);
        return it == m_.end() ? nullptr : &it->second;
    }
    Flow* insert(const FlowKey& k, const Flow& f) { return &(m_[k] = f); }
    bool erase(const FlowKey& k) { return m_.erase(k) != 0; }
    std::size_t size() const { return m_.size(); }

private:
    std::unordered_map<FlowKey, Flow, FlowKeyHash> m_;
};

struct TrackerStats {
    std::uint64_t flows_created = 0;
    std::uint64_t untracked = 0;            // table full: fell back to stateless behaviour
    std::uint64_t syn_resolved_rst = 0;     // server RST
    std::uint64_t syn_resolved_icmp = 0;    // ICMP unreachable
    std::uint64_t syn_resolved_client_rst = 0;
    std::uint64_t syn_resolved_timeout = 0;
    std::uint64_t udp_probes = 0;
    std::uint64_t connect_hints = 0;
    std::uint64_t ack_hints = 0;
    std::uint64_t out_of_order = 0;         // packet older than the tracker's clock
};

// Default timer heap: the standard priority queue, inverted so the earliest deadline is on top.
template <class T>
using StdMinHeap = std::priority_queue<T, std::vector<T>, std::greater<T>>;

// ---- the tracker -----------------------------------------------------------------------

template <class Table = StdFlowTable, template <class> class Heap = StdMinHeap>
class FlowTracker {
public:
    explicit FlowTracker(TrackerOptions opt = {}) : opt_(opt) {}

    // Releases due timers (events stamped at their deadlines), then the packet's own event,
    // then any event this packet resolved (same timestamp). Appends to `out` in time order.
    void on_packet(const PacketInfo& p, std::vector<Event>& out) {
        advance(p.ts, out);
        if (!p.has_l4) return out.push_back(base_event(p));
        switch (p.proto) {
            case Proto::TCP: on_tcp(p, out); break;
            case Proto::UDP: on_udp(p, out); break;
            case Proto::ICMP: on_icmp(p, out); break;
            default: out.push_back(base_event(p)); break;
        }
    }

    // Moves the clock forward and releases timers due by `ts`. Call for packets that bypass the
    // tracker (malformed) so their events stay ordered behind earlier resolutions.
    void advance(TimeUs ts, std::vector<Event>& out) {
        if (!started_) {
            started_ = true;
            start_ts_ = ts;
            now_ = ts;
        }
        if (ts < now_) ++stats_.out_of_order;
        now_ = std::max(now_, ts);
        while (!heap_.empty() && heap_.top().due <= now_) pop_and_fire(out);
    }

    // End of input: let every remaining timer expire as if the capture had simply gone quiet.
    void flush(std::vector<Event>& out) {
        while (!heap_.empty()) pop_and_fire(out);
    }

    std::size_t flows() const { return table_.size(); }
    const TrackerStats& stats() const { return stats_; }
    const TrackerOptions& options() const { return opt_; }
    Table& table() { return table_; }

private:
    // Ordered by deadline, then by when the timer was set. The tie-break makes equal deadlines fire
    // first-in first-out on any heap and any standard library, so a replay is deterministic across
    // HP_OWN_DS and across compilers (an unstable heap would otherwise pick its own order).
    struct Timer {
        TimeUs due;
        std::uint64_t seq;
        FlowKey key;
        std::uint64_t gen;
        bool operator>(const Timer& o) const { return due != o.due ? due > o.due : seq > o.seq; }
        bool operator<(const Timer& o) const { return due != o.due ? due < o.due : seq < o.seq; }
    };
    enum class Cause { SERVER_RST, ICMP, CLIENT_RST, TIMEOUT };

    // ---- helpers ----
    static Event base_event(const PacketInfo& p) {
        Event e;
        e.ts = p.ts;
        e.kind = EventKind::PACKET;
        e.proto = p.proto;
        e.src = p.src;
        e.dst = p.dst;
        e.sport = p.sport;
        e.dport = p.dport;
        e.tcp_flags = p.flags;
        e.length = p.length;
        return e;
    }

    static bool from_initiator(const Flow& f, const PacketInfo& p) {
        return p.src == f.init_ip && p.sport == f.init_port;
    }

    static std::uint32_t delay_ms(TimeUs from, TimeUs to) {
        const TimeUs d = to > from ? to - from : 0;
        const TimeUs ms = d / 1000;
        return ms > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<std::uint32_t>(ms);
    }

    void arm(const FlowKey& k, Flow& f, TimeUs due) {
        f.due = due;
        heap_.push(Timer{due, ++timer_seq_, k, f.gen});
    }

    void close(const FlowKey& k, Flow& f, TimeUs t) {
        f.state = FlowState::CLOSED;
        arm(k, f, t + opt_.linger_us);
    }

    Flow* create(const FlowKey& k, const PacketInfo& p, FlowState st, TimeUs due) {
        if (table_.size() >= opt_.max_flows) {
            ++stats_.untracked;
            return nullptr;
        }
        Flow f;
        f.init_ip = p.src;
        f.resp_ip = p.dst;
        f.init_port = p.sport;
        f.resp_port = p.dport;
        f.proto = p.proto;
        f.state = st;
        f.first_ts = f.last_ts = p.ts;
        f.gen = ++next_gen_;
        Flow* stored = table_.insert(k, f);
        ++stats_.flows_created;
        arm(k, *stored, due);
        return stored;
    }

    // A handshake that will never complete: pay out the owed SYN_ONLY (resolved mode).
    void resolve_syn(Flow& f, TimeUs t, Cause why, std::vector<Event>& out) {
        if (!f.syn_pending) return;
        f.syn_pending = false;
        switch (why) {
            case Cause::SERVER_RST: ++stats_.syn_resolved_rst; break;
            case Cause::ICMP: ++stats_.syn_resolved_icmp; break;
            case Cause::CLIENT_RST: ++stats_.syn_resolved_client_rst; break;
            case Cause::TIMEOUT: ++stats_.syn_resolved_timeout; break;
        }
        Event e;
        e.ts = t;
        e.kind = EventKind::PACKET;
        e.proto = Proto::TCP;
        e.src = f.init_ip;
        e.dst = f.resp_ip;
        e.sport = f.init_port;
        e.dport = f.resp_port;
        e.tcp_flags = tcpflag::SYN;
        e.hint = ScanHint::SYN_ONLY;
        e.aux = delay_ms(f.first_ts, t);
        out.push_back(e);
    }

    void udp_probe(Flow& f, TimeUs t, std::vector<Event>& out) {
        ++stats_.udp_probes;
        Event e;
        e.ts = t;
        e.kind = EventKind::PACKET;
        e.proto = Proto::UDP;
        e.src = f.init_ip;
        e.dst = f.resp_ip;
        e.sport = f.init_port;
        e.dport = f.resp_port;
        e.hint = ScanHint::UDP_PROBE;
        e.aux = delay_ms(f.first_ts, t);
        out.push_back(e);
    }

    // ---- timers ----
    void pop_and_fire(std::vector<Event>& out) {
        const Timer t = heap_.top();
        heap_.pop();
        Flow* f = table_.find(t.key);
        if (!f || f->gen != t.gen || f->due != t.due) return;  // stale entry
        switch (f->state) {
            case FlowState::SYN_SEEN:
            case FlowState::SYNACK_SEEN:
                resolve_syn(*f, t.due, Cause::TIMEOUT, out);
                close(t.key, *f, t.due);
                break;
            case FlowState::UDP_WAIT:
                udp_probe(*f, t.due, out);
                close(t.key, *f, t.due);
                break;
            case FlowState::ESTABLISHED:
            case FlowState::CLOSING:
            case FlowState::UDP_OPEN:
                if (f->last_ts + opt_.idle_us > t.due) arm(t.key, *f, f->last_ts + opt_.idle_us);  // still active
                else table_.erase(t.key);
                break;
            case FlowState::CLOSED:
                table_.erase(t.key);
                break;
        }
    }

    // ---- TCP ----
    void on_tcp(const PacketInfo& p, std::vector<Event>& out) {
        using namespace tcpflag;
        Event ev = base_event(p);
        const FlowKey key = make_flow_key(Proto::TCP, p.src, p.sport, p.dst, p.dport);
        const bool syn = (p.flags & (SYN | ACK)) == SYN;
        const bool synack = (p.flags & (SYN | ACK)) == (SYN | ACK);
        const bool rst = (p.flags & RST) != 0;
        const bool fin = (p.flags & FIN) != 0;
        const bool pure_ack = p.flags == ACK;
        const bool ackish = (p.flags & ACK) && !(p.flags & (SYN | FIN | RST));
        ScanHint stateless = classify_tcp_flags(p.flags);
        if (stateless == ScanHint::SYN_ONLY) stateless = ScanHint::NONE;  // the tracker decides SYNs

        Flow* f = table_.find(key);
        if (f && f->state == FlowState::CLOSED && syn) {  // same tuple reused after the old flow finished
            table_.erase(key);
            f = nullptr;
        }

        if (!f) {
            ev.hint = stateless;
            if (syn) {
                Flow* nf = create(key, p, FlowState::SYN_SEEN, p.ts + opt_.half_open_us);
                if (nf) {
                    nf->syn_pending = opt_.syn_resolved;
                    ev.hint = opt_.syn_resolved ? ScanHint::NONE : ScanHint::SYN_ONLY;
                } else {
                    ev.hint = ScanHint::SYN_ONLY;  // table full: report now rather than lose the probe
                }
            } else if (ackish) {
                if (pure_ack && p.ts - start_ts_ >= opt_.warmup_us) {
                    ev.hint = ScanHint::ACK;
                    ++stats_.ack_hints;
                }
                // Pick the connection up mid-stream so its next packets are not hinted too.
                create(key, p, FlowState::ESTABLISHED, p.ts + opt_.idle_us);
            }
            out.push_back(ev);
            return;
        }

        f->last_ts = p.ts;
        std::vector<Event> resolved;  // events this packet resolves, emitted after its own
        if (from_initiator(*f, p)) {
            ev.hint = stateless;
            if (syn && !opt_.syn_resolved) ev.hint = ScanHint::SYN_ONLY;  // a retransmit still counts toward the SYN rate
            if (p.payload_len > 0) f->init_payload = true;
            if (rst) {
                if (f->state == FlowState::SYN_SEEN || f->state == FlowState::SYNACK_SEEN) {
                    resolve_syn(*f, p.ts, Cause::CLIENT_RST, resolved);
                } else if (f->state == FlowState::ESTABLISHED && f->handshake_done && !f->init_payload &&
                           !f->connect_emitted && ev.hint == ScanHint::NONE) {
                    ev.hint = ScanHint::CONNECT;
                    f->connect_emitted = true;
                    ++stats_.connect_hints;
                }
                close(key, *f, p.ts);
            } else {
                if (f->state == FlowState::SYNACK_SEEN && (p.flags & ACK) && !syn) {
                    f->state = FlowState::ESTABLISHED;  // third packet of the handshake
                    f->handshake_done = true;
                    f->syn_pending = false;
                    arm(key, *f, p.ts + opt_.idle_us);
                }
                if (fin) {
                    if (f->state == FlowState::ESTABLISHED && f->handshake_done && !f->init_payload &&
                        !f->connect_emitted && ev.hint == ScanHint::NONE) {
                        ev.hint = ScanHint::CONNECT;
                        f->connect_emitted = true;
                        ++stats_.connect_hints;
                    }
                    f->fin_init = true;
                    if (f->state == FlowState::ESTABLISHED || f->state == FlowState::CLOSING) {
                        if (f->fin_resp) close(key, *f, p.ts);
                        else f->state = FlowState::CLOSING;
                    }
                }
            }
        } else {  // from the responder: never hinted
            ev.hint = ScanHint::NONE;
            if (rst) {
                if (f->state == FlowState::SYN_SEEN || f->state == FlowState::SYNACK_SEEN)
                    resolve_syn(*f, p.ts, Cause::SERVER_RST, resolved);
                close(key, *f, p.ts);
            } else if (synack && f->state == FlowState::SYN_SEEN) {
                f->state = FlowState::SYNACK_SEEN;
            } else if (fin) {
                f->fin_resp = true;
                if (f->state == FlowState::ESTABLISHED || f->state == FlowState::CLOSING) {
                    if (f->fin_init) close(key, *f, p.ts);
                    else f->state = FlowState::CLOSING;
                }
            }
        }
        out.push_back(ev);
        out.insert(out.end(), resolved.begin(), resolved.end());
    }

    // ---- UDP ----
    void on_udp(const PacketInfo& p, std::vector<Event>& out) {
        Event ev = base_event(p);
        if (is_group_address(p.dst)) {  // a query to everyone: remember who asked, open no flow
            remember_group_query(p.src, p.sport, p.ts);
            out.push_back(ev);
            return;
        }
        const FlowKey key = make_flow_key(Proto::UDP, p.src, p.sport, p.dst, p.dport);
        Flow* f = table_.find(key);
        if (!f) {
            // No flow during warmup: a reply to a query sent before the capture began must not
            // be mistaken for an unanswered probe. Nor is a unicast answer to a recent group query.
            if (p.ts - start_ts_ >= opt_.warmup_us && !answers_group_query(p.dst, p.dport, p.ts))
                create(key, p, FlowState::UDP_WAIT, p.ts + opt_.udp_wait_us);
        } else {
            f->last_ts = p.ts;
            if (f->state == FlowState::UDP_WAIT && !from_initiator(*f, p)) {
                f->state = FlowState::UDP_OPEN;  // answered: an ordinary exchange, not a probe
                arm(key, *f, p.ts + opt_.idle_us);
            }
        }
        out.push_back(ev);
    }

    // ---- group (broadcast/multicast) queries ----
    static std::uint64_t endpoint(Ipv4 ip, std::uint16_t port) { return (std::uint64_t(ip.v) << 16) | port; }
    void remember_group_query(Ipv4 ip, std::uint16_t port, TimeUs ts) {
        if (group_queries_.size() >= opt_.max_flows) group_queries_.clear();  // hostile-size cap
        group_queries_[endpoint(ip, port)] = ts;
    }
    bool answers_group_query(Ipv4 ip, std::uint16_t port, TimeUs ts) {
        auto it = group_queries_.find(endpoint(ip, port));
        if (it == group_queries_.end()) return false;
        if (ts - it->second > opt_.udp_wait_us) {  // stale: forget it
            group_queries_.erase(it);
            return false;
        }
        return true;
    }

    // ---- ICMP ----
    void on_icmp(const PacketInfo& p, std::vector<Event>& out) {
        out.push_back(base_event(p));
        if (!p.icmp_unreach) return;
        if (p.inner_proto != Proto::TCP && p.inner_proto != Proto::UDP) return;
        const FlowKey key = make_flow_key(p.inner_proto, p.inner_src, p.inner_sport, p.inner_dst, p.inner_dport);
        Flow* f = table_.find(key);
        if (!f || !(f->init_ip == p.inner_src && f->init_port == p.inner_sport)) return;  // not our initiator's packet
        f->last_ts = p.ts;
        if (f->proto == Proto::TCP) {
            if (f->state == FlowState::SYN_SEEN || f->state == FlowState::SYNACK_SEEN) {
                resolve_syn(*f, p.ts, Cause::ICMP, out);
                close(key, *f, p.ts);
            }
        } else if (f->state == FlowState::UDP_WAIT && p.icmp_code == 3) {  // port unreachable
            udp_probe(*f, p.ts, out);
            close(key, *f, p.ts);
        }
    }

    TrackerOptions opt_;
    Table table_;
    TrackerStats stats_;
    Heap<Timer> heap_;
    std::uint64_t next_gen_ = 0;
    std::uint64_t timer_seq_ = 0;
    std::unordered_map<std::uint64_t, TimeUs> group_queries_;  // (ip, port) that asked a group -> when
    bool started_ = false;
    TimeUs start_ts_ = 0;
    TimeUs now_ = 0;
};

}  // namespace wire
}  // namespace hp
