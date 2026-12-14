#include "tracegen/tracegen.h"

#include <algorithm>
#include <istream>
#include <ostream>
#include <sstream>

#include "parser/packet.h"
#include "pcap/pcap_io.h"

namespace hp {
namespace wire {

namespace {

void put16(Bytes& b, std::uint16_t v) {
    b.push_back(static_cast<std::uint8_t>(v >> 8));
    b.push_back(static_cast<std::uint8_t>(v & 0xFF));
}
void put32(Bytes& b, std::uint32_t v) {
    put16(b, static_cast<std::uint16_t>(v >> 16));
    put16(b, static_cast<std::uint16_t>(v & 0xFFFF));
}
void set16(Bytes& b, std::size_t at, std::uint16_t v) {
    b[at] = static_cast<std::uint8_t>(v >> 8);
    b[at + 1] = static_cast<std::uint8_t>(v & 0xFF);
}

// Locally administered MAC derived from the IP, so frames are self-consistent.
void put_mac(Bytes& b, Ipv4 ip) {
    b.push_back(0x02);
    b.push_back(0x00);
    put32(b, ip.v);
}

// Ethernet + IPv4 around an L4 segment whose checksum field is still zero.
Bytes wrap(Ipv4 src, Ipv4 dst, std::uint8_t proto, Bytes l4, std::size_t l4_csum_off, bool udp = false) {
    const std::uint16_t csum = l4_checksum(src, dst, proto, l4.data(), l4.size());
    if (l4_csum_off != static_cast<std::size_t>(-1))
        set16(l4, l4_csum_off, (udp && csum == 0) ? std::uint16_t{0xFFFF} : csum);

    Bytes f;
    put_mac(f, dst);
    put_mac(f, src);
    put16(f, kEtherIpv4);
    const std::size_t ip_at = f.size();
    f.push_back(0x45);
    f.push_back(0x00);
    put16(f, static_cast<std::uint16_t>(20 + l4.size()));
    put16(f, 0);       // identification
    put16(f, 0x4000);  // DF
    f.push_back(64);   // TTL
    f.push_back(proto);
    put16(f, 0);       // checksum placeholder
    put32(f, src.v);
    put32(f, dst.v);
    set16(f, ip_at + 10, internet_checksum(f.data() + ip_at, 20));
    f.insert(f.end(), l4.begin(), l4.end());
    while (f.size() < 60) f.push_back(0);  // Ethernet minimum frame; parsers must ignore this padding
    return f;
}

}  // namespace

Bytes build_tcp_packet(Ipv4 src, Ipv4 dst, std::uint16_t sport, std::uint16_t dport, std::uint8_t flags,
                       std::uint32_t seq, std::uint32_t ack, const Bytes& payload) {
    const bool syn = (flags & tcpflag::SYN) != 0;
    Bytes t;
    put16(t, sport);
    put16(t, dport);
    put32(t, seq);
    put32(t, ack);
    t.push_back(syn ? 0x60 : 0x50);  // data offset: 6 words with the MSS option, else 5
    t.push_back(flags);
    put16(t, 64240);  // window
    put16(t, 0);      // checksum placeholder
    put16(t, 0);      // urgent pointer
    if (syn) {        // MSS 1460
        t.push_back(2);
        t.push_back(4);
        put16(t, 1460);
    }
    t.insert(t.end(), payload.begin(), payload.end());
    return wrap(src, dst, 6, std::move(t), 16);
}

Bytes build_udp_packet(Ipv4 src, Ipv4 dst, std::uint16_t sport, std::uint16_t dport, const Bytes& payload) {
    Bytes u;
    put16(u, sport);
    put16(u, dport);
    put16(u, static_cast<std::uint16_t>(8 + payload.size()));
    put16(u, 0);
    u.insert(u.end(), payload.begin(), payload.end());
    return wrap(src, dst, 17, std::move(u), 6, true);
}

Bytes build_icmp_echo(Ipv4 src, Ipv4 dst, bool reply, std::uint16_t ident, std::uint16_t seq) {
    Bytes i;
    i.push_back(reply ? 0 : 8);
    i.push_back(0);
    put16(i, 0);
    put16(i, ident);
    put16(i, seq);
    for (int k = 0; k < 32; ++k) i.push_back(static_cast<std::uint8_t>('a' + k % 23));
    // ICMP has no pseudo-header: checksum is over the message alone.
    set16(i, 2, internet_checksum(i.data(), i.size()));
    return wrap(src, dst, 1, std::move(i), static_cast<std::size_t>(-1));
}

Bytes dns_query_payload(std::uint16_t id, const std::string& name) {
    Bytes d;
    put16(d, id);
    put16(d, 0x0100);  // standard query, recursion desired
    put16(d, 1);       // one question
    put16(d, 0);
    put16(d, 0);
    put16(d, 0);
    std::size_t start = 0;
    while (start <= name.size()) {
        std::size_t dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        d.push_back(static_cast<std::uint8_t>(dot - start));
        for (std::size_t k = start; k < dot; ++k) d.push_back(static_cast<std::uint8_t>(name[k]));
        start = dot + 1;
    }
    d.push_back(0);
    put16(d, 1);  // type A
    put16(d, 1);  // class IN
    return d;
}

Bytes dns_response_payload(std::uint16_t id, const std::string& name) {
    Bytes q = dns_query_payload(id, name);
    q[2] = 0x81;  // response, recursion desired + available
    q[3] = 0x80;
    q[7] = 1;     // one answer
    q.push_back(0xC0);
    q.push_back(0x0C);  // name: pointer to the question
    put16(q, 1);        // type A
    put16(q, 1);        // class IN
    put32(q, 60);       // TTL
    put16(q, 4);
    put32(q, 0x5DB8D822u);  // 93.184.216.34
    return q;
}

Bytes build_icmp_unreachable(Ipv4 src, Ipv4 dst, std::uint8_t code, const Bytes& original_frame) {
    Bytes i;
    i.push_back(3);
    i.push_back(code);
    put16(i, 0);
    put32(i, 0);  // unused
    // Quote the original IP header (20 bytes) plus the first 8 bytes of its payload.
    const std::size_t from = 14;
    const std::size_t n = std::min<std::size_t>(28, original_frame.size() > from ? original_frame.size() - from : 0);
    i.insert(i.end(), original_frame.begin() + static_cast<std::ptrdiff_t>(from),
             original_frame.begin() + static_cast<std::ptrdiff_t>(from + n));
    set16(i, 2, internet_checksum(i.data(), i.size()));
    return wrap(src, dst, 1, std::move(i), static_cast<std::size_t>(-1));
}

// ---- TraceBuilder -------------------------------------------------------------

TraceBuilder::TraceBuilder(std::uint32_t seed) : state_(seed ? seed : 0x9E3779B9u) {}

std::uint32_t TraceBuilder::rnd() {  // xorshift32: same output on every platform
    state_ ^= state_ << 13;
    state_ ^= state_ >> 17;
    state_ ^= state_ << 5;
    return state_;
}

std::uint16_t TraceBuilder::ephemeral() { return static_cast<std::uint16_t>(32768 + rnd() % 28000); }

void TraceBuilder::emit(TimeUs ts, Bytes data) { trace_.packets.push_back(TracePacket{ts, std::move(data)}); }

TimeUs TraceBuilder::tcp_session(Ipv4 c, Ipv4 s, std::uint16_t sp, std::uint16_t dp, TimeUs t0,
                                 std::size_t request_len) {
    using namespace tcpflag;
    const std::uint32_t cseq = rnd(), sseq = rnd();
    const Bytes req(request_len, 'G'), rsp(600, 'H');
    const std::uint32_t rl = static_cast<std::uint32_t>(request_len);
    TimeUs t = t0;
    emit(t, build_tcp_packet(c, s, sp, dp, SYN, cseq, 0));
    emit(t += 300, build_tcp_packet(s, c, dp, sp, SYN | ACK, sseq, cseq + 1));
    emit(t += 300, build_tcp_packet(c, s, sp, dp, ACK, cseq + 1, sseq + 1));
    emit(t += 2000, build_tcp_packet(c, s, sp, dp, PSH | ACK, cseq + 1, sseq + 1, req));
    emit(t += 5000, build_tcp_packet(s, c, dp, sp, PSH | ACK, sseq + 1, cseq + 1 + rl, rsp));
    emit(t += 300, build_tcp_packet(c, s, sp, dp, ACK, cseq + 1 + rl, sseq + 601));
    emit(t += 3000, build_tcp_packet(c, s, sp, dp, FIN | ACK, cseq + 1 + rl, sseq + 601));
    emit(t += 300, build_tcp_packet(s, c, dp, sp, FIN | ACK, sseq + 601, cseq + 2 + rl));
    emit(t += 300, build_tcp_packet(c, s, sp, dp, ACK, cseq + 2 + rl, sseq + 602));
    return t;
}

void TraceBuilder::add_web_client(Ipv4 c, Ipv4 s, TimeUs t0) {
    const std::uint16_t sp = ephemeral();
    const std::uint16_t dp = (rnd() & 1) ? 443 : 80;
    const TimeUs end = tcp_session(c, s, sp, dp, t0, 120);
    trace_.truth.push_back(TruthRow{c, "benign_web", t0, end});
}

void TraceBuilder::add_multiport_client(Ipv4 c, Ipv4 s, TimeUs t0, int n, std::uint16_t first, TimeUs gap) {
    TimeUs t = t0, last = t0;
    for (int i = 0; i < n; ++i, t += gap) last = tcp_session(c, s, ephemeral(), static_cast<std::uint16_t>(first + i), t, 60);
    trace_.truth.push_back(TruthRow{c, "benign_multiport", t0, last});
}

void TraceBuilder::add_dns_client(Ipv4 c, Ipv4 r, TimeUs t0, const std::string& name) {
    const std::uint16_t sp = ephemeral();
    const std::uint16_t id = static_cast<std::uint16_t>(rnd());
    emit(t0, build_udp_packet(c, r, sp, 53, dns_query_payload(id, name)));
    emit(t0 + 800, build_udp_packet(r, c, 53, sp, dns_response_payload(id, name)));
    trace_.truth.push_back(TruthRow{c, "benign_dns", t0, t0 + 800});
}

void TraceBuilder::add_ping(Ipv4 c, Ipv4 s, TimeUs t0, int count) {
    const std::uint16_t id = static_cast<std::uint16_t>(rnd());
    TimeUs t = t0;
    for (int i = 0; i < count; ++i, t += 1000000) {
        emit(t, build_icmp_echo(c, s, false, id, static_cast<std::uint16_t>(i)));
        emit(t + 400, build_icmp_echo(s, c, true, id, static_cast<std::uint16_t>(i)));
    }
    trace_.truth.push_back(TruthRow{c, "benign_ping", t0, t - 1000000 + 400});
}

void TraceBuilder::add_syn_sweep(Ipv4 a, Ipv4 s, TimeUs t0, int n, std::uint16_t first, TimeUs gap) {
    using namespace tcpflag;
    const std::uint16_t sp = ephemeral();
    TimeUs t = t0, last = t0;
    for (int i = 0; i < n; ++i, t += gap) {
        const std::uint16_t dp = static_cast<std::uint16_t>(first + i);
        const std::uint32_t seq = rnd();
        emit(t, build_tcp_packet(a, s, sp, dp, SYN, seq, 0));
        const bool open = dp == 80 || dp == 443 || dp == 8080;
        if (open) {
            emit(t + 250, build_tcp_packet(s, a, dp, sp, SYN | ACK, rnd(), seq + 1));
            emit(t + 500, build_tcp_packet(a, s, sp, dp, RST, seq + 1, 0));  // scanner aborts
        } else {
            emit(t + 250, build_tcp_packet(s, a, dp, sp, RST | ACK, 0, seq + 1));
        }
        last = t + 500;
    }
    trace_.truth.push_back(TruthRow{a, "syn_sweep", t0, last});
}

void TraceBuilder::add_connect_scan(Ipv4 a, Ipv4 s, TimeUs t0, int n, std::uint16_t first, TimeUs gap) {
    using namespace tcpflag;
    TimeUs t = t0, last = t0;
    for (int i = 0; i < n; ++i, t += gap) {
        const std::uint16_t sp = ephemeral();
        const std::uint16_t dp = static_cast<std::uint16_t>(first + i);
        const std::uint32_t cseq = rnd(), sseq = rnd();
        emit(t, build_tcp_packet(a, s, sp, dp, SYN, cseq, 0));
        emit(t + 250, build_tcp_packet(s, a, dp, sp, SYN | ACK, sseq, cseq + 1));
        emit(t + 500, build_tcp_packet(a, s, sp, dp, ACK, cseq + 1, sseq + 1));
        emit(t + 800, build_tcp_packet(a, s, sp, dp, RST | ACK, cseq + 1, sseq + 1));  // close, no payload
        last = t + 800;
    }
    trace_.truth.push_back(TruthRow{a, "connect_scan", t0, last});
}

void TraceBuilder::add_flag_scan(Ipv4 a, Ipv4 s, TimeUs t0, int n, std::uint16_t first, TimeUs gap, std::uint8_t flags,
                                 const std::string& cls) {
    using namespace tcpflag;
    const std::uint16_t sp = ephemeral();
    TimeUs t = t0, last = t0;
    for (int i = 0; i < n; ++i, t += gap) {
        const std::uint16_t dp = static_cast<std::uint16_t>(first + i);
        emit(t, build_tcp_packet(a, s, sp, dp, flags, rnd(), 0));
        emit(t + 250, build_tcp_packet(s, a, dp, sp, RST | ACK, 0, 0));
        last = t + 250;
    }
    trace_.truth.push_back(TruthRow{a, cls, t0, last});
}

void TraceBuilder::add_filtered_syn_sweep(Ipv4 a, Ipv4 s, TimeUs t0, int n, std::uint16_t first, TimeUs gap) {
    using namespace tcpflag;
    const std::uint16_t sp = ephemeral();
    TimeUs t = t0, last = t0;
    for (int i = 0; i < n; ++i, t += gap) {
        emit(t, build_tcp_packet(a, s, sp, static_cast<std::uint16_t>(first + i), SYN, rnd(), 0));
        last = t;
    }
    trace_.truth.push_back(TruthRow{a, "syn_sweep", t0, last});  // contract class; the drop is in the network
}

void TraceBuilder::add_udp_scan(Ipv4 a, Ipv4 s, TimeUs t0, int n, std::uint16_t first, TimeUs gap, bool reply) {
    const std::uint16_t sp = ephemeral();
    TimeUs t = t0, last = t0;
    for (int i = 0; i < n; ++i, t += gap) {
        const std::uint16_t dp = static_cast<std::uint16_t>(first + i);
        Bytes probe = build_udp_packet(a, s, sp, dp, Bytes(12, 0));
        last = t;
        if (reply) {
            emit(t + 300, build_icmp_unreachable(s, a, 3, probe));
            last = t + 300;
        }
        emit(t, std::move(probe));
    }
    trace_.truth.push_back(TruthRow{a, "udp_scan", t0, last});
}

void TraceBuilder::add_ack_scan(Ipv4 a, Ipv4 s, TimeUs t0, int n, std::uint16_t first, TimeUs gap) {
    using namespace tcpflag;
    const std::uint16_t sp = ephemeral();
    TimeUs t = t0, last = t0;
    for (int i = 0; i < n; ++i, t += gap) {
        const std::uint16_t dp = static_cast<std::uint16_t>(first + i);
        const std::uint32_t seq = rnd(), ack = rnd();
        emit(t, build_tcp_packet(a, s, sp, dp, ACK, seq, ack));
        emit(t + 250, build_tcp_packet(s, a, dp, sp, RST, ack, 0));  // unsolicited ACK -> bare RST
        last = t + 250;
    }
    trace_.truth.push_back(TruthRow{a, "ack_scan", t0, last});
}

void TraceBuilder::add_syn_burst(Ipv4 a, Ipv4 s, TimeUs t0, int n, std::uint16_t port, TimeUs gap) {
    using namespace tcpflag;
    const std::uint16_t sp0 = ephemeral();  // 32768..60767, so sp0 + n cannot wrap
    TimeUs t = t0, last = t0;
    for (int i = 0; i < n; ++i, t += gap) {
        const std::uint16_t sp = static_cast<std::uint16_t>(sp0 + i);  // distinct, so every SYN is its own flow
        const std::uint32_t seq = rnd();
        emit(t, build_tcp_packet(a, s, sp, port, SYN, seq, 0));
        emit(t + 250, build_tcp_packet(s, a, port, sp, RST | ACK, 0, seq + 1));
        last = t + 250;
    }
    trace_.truth.push_back(TruthRow{a, "syn_burst", t0, last});
}

namespace {
// A TCP connection with correct sequence numbers, so Wireshark follows it as one stream.
struct TcpConn {
    Ipv4 c, s;
    std::uint16_t cp, sp;
    std::uint32_t cseq, sseq;  // next sequence number each side will send
    Bytes seg(bool from_client, std::uint8_t flags, const std::string& text = "") {
        const Bytes payload(text.begin(), text.end());
        Bytes b = from_client ? build_tcp_packet(c, s, cp, sp, flags, cseq, sseq, payload)
                              : build_tcp_packet(s, c, sp, cp, flags, sseq, cseq, payload);
        std::uint32_t& mine = from_client ? cseq : sseq;
        mine += static_cast<std::uint32_t>(payload.size()) + ((flags & (tcpflag::SYN | tcpflag::FIN)) ? 1u : 0u);
        return b;
    }
};
}  // namespace

TimeUs TraceBuilder::add_ftp_login(Ipv4 client, Ipv4 server, TimeUs t0, int typos, std::uint16_t port) {
    using namespace tcpflag;
    TcpConn k{client, server, ephemeral(), port, rnd(), rnd()};
    TimeUs t = t0;
    emit(t, k.seg(true, SYN));
    emit(t += 300, k.seg(false, SYN | ACK));
    emit(t += 300, k.seg(true, ACK));
    emit(t += 2000, k.seg(false, PSH | ACK, "220 FTP server ready\r\n"));
    for (int i = 0; i <= typos; ++i) {
        const bool last = i == typos;
        emit(t += 400000, k.seg(true, PSH | ACK, "USER alice\r\n"));
        emit(t += 1500, k.seg(false, PSH | ACK, "331 Password required for alice\r\n"));
        emit(t += 600000, k.seg(true, PSH | ACK, last ? "PASS correct horse\r\n" : "PASS corect horse\r\n"));
        emit(t += 30000, k.seg(false, PSH | ACK, last ? "230 User alice logged in\r\n" : "530 Login incorrect.\r\n"));
    }
    emit(t += 2000000, k.seg(true, PSH | ACK, "QUIT\r\n"));
    emit(t += 1500, k.seg(false, PSH | ACK, "221 Goodbye\r\n"));
    emit(t += 300, k.seg(false, FIN | ACK));
    emit(t += 300, k.seg(true, FIN | ACK));
    emit(t += 300, k.seg(false, ACK));
    return t;
}

void TraceBuilder::add_ftp_bruteforce(Ipv4 a, Ipv4 s, TimeUs t0, int attempts, TimeUs gap, std::uint16_t port) {
    using namespace tcpflag;
    static const char* const kUsers[] = {"admin", "root", "ftp", "test", "user"};
    static const char* const kPass[] = {"123456", "password", "admin", "letmein", "qwerty", "root", "12345678", "toor"};
    TcpConn k{a, s, ephemeral(), port, rnd(), rnd()};
    TimeUs t = t0;
    emit(t, k.seg(true, SYN));
    emit(t += 300, k.seg(false, SYN | ACK));
    emit(t += 300, k.seg(true, ACK));
    emit(t += 2000, k.seg(false, PSH | ACK, "220 FTP server ready\r\n"));
    for (int i = 0; i < attempts; ++i) {
        const TimeUs at = t0 + 5000 + static_cast<TimeUs>(i) * gap;
        const std::string user = kUsers[i % 5], pass = kPass[i % 8];
        emit(at, k.seg(true, PSH | ACK, "USER " + user + "\r\n"));
        emit(at + 1500, k.seg(false, PSH | ACK, "331 Password required for " + user + "\r\n"));
        emit(at + 3000, k.seg(true, PSH | ACK, "PASS " + pass + "\r\n"));
        emit(at + 40000, k.seg(false, PSH | ACK, "530 Login incorrect.\r\n"));
        t = at + 40000;
    }
    emit(t += 100000, k.seg(true, PSH | ACK, "QUIT\r\n"));
    emit(t += 1500, k.seg(false, PSH | ACK, "221 Goodbye\r\n"));
    emit(t += 300, k.seg(false, FIN | ACK));
    emit(t += 300, k.seg(true, FIN | ACK));
    emit(t += 300, k.seg(false, ACK));
    trace_.truth.push_back(TruthRow{a, "brute_force", t0, t});
}

Trace TraceBuilder::finish() {
    std::stable_sort(trace_.packets.begin(), trace_.packets.end(),
                     [](const TracePacket& x, const TracePacket& y) { return x.ts < y.ts; });
    return std::move(trace_);
}

Trace make_mvp_trace(std::uint32_t seed) {
    TraceBuilder b(seed);
    const Ipv4 server = make_ipv4(10, 0, 0, 1), dns = make_ipv4(10, 0, 0, 53);
    const TimeUs t0 = kTraceEpochUs;
    // Benign: six clients spread over the first minute. Each touches at most a couple of ports.
    for (unsigned i = 0; i < 6; ++i) {
        const Ipv4 c = make_ipv4(10, 0, 1, 10 + i);
        const TimeUs at = t0 + (2 + 9 * i) * kUsPerSec;
        b.add_web_client(c, server, at);
        if (i % 2 == 0) b.add_dns_client(c, dns, at - 500000, "www.example.com");
        if (i % 3 == 0) b.add_ping(make_ipv4(10, 0, 2, 10 + i), server, at + kUsPerSec, 3);
    }
    // Attacks start after the 30 s warm-up.
    b.add_syn_sweep(make_ipv4(10, 0, 0, 66), server, t0 + 35 * kUsPerSec, 25, 20, 100000);
    b.add_connect_scan(make_ipv4(10, 0, 0, 67), server, t0 + 50 * kUsPerSec, kScanPorts, 20, 200000);
    return b.finish();
}

Trace make_compare_trace(std::uint32_t seed) {
    TraceBuilder b(seed);
    const Ipv4 server = make_ipv4(10, 0, 0, 1), dns = make_ipv4(10, 0, 0, 53);
    auto at = [](unsigned sec) { return kTraceEpochUs + static_cast<TimeUs>(sec) * kUsPerSec; };
    for (unsigned i = 0; i < 3; ++i) {  // ordinary users
        const Ipv4 c = make_ipv4(10, 0, 1, 10 + i);
        b.add_dns_client(c, dns, at(1 + 10 * i), "www.example.com");
        b.add_web_client(c, server, at(2 + 10 * i));
    }
    b.add_multiport_client(make_ipv4(10, 0, 3, 5), server, at(40), 12, 9000, 200000);  // never 8000/8001: trap ports
    b.add_syn_sweep(make_ipv4(10, 0, 0, 66), server, at(60), 25, 20, 100000);         // closed ports: RST
    b.add_connect_scan(make_ipv4(10, 0, 0, 67), server, at(80), kScanPorts, 20, 200000);
    b.add_filtered_syn_sweep(make_ipv4(10, 0, 0, 68), server, at(100), 25, 20, 100000);  // dropped: silence
    b.add_udp_scan(make_ipv4(10, 0, 0, 69), server, at(150), kScanPorts, 1000, 200000, true);
    b.add_ack_scan(make_ipv4(10, 0, 0, 70), server, at(170), kScanPorts, 20, 200000);
    // Stateless flag scans: the first bad-flags packet is WATCH, a second within ~40 s is REDIRECT.
    b.add_flag_scan(make_ipv4(10, 0, 0, 71), server, at(190), 6, 20, 200000, tcpflag::FIN, "fin_scan");
    b.add_flag_scan(make_ipv4(10, 0, 0, 72), server, at(200), 6, 20, 200000, 0, "null_scan");
    b.add_flag_scan(make_ipv4(10, 0, 0, 73), server, at(210), 6, 20, 200000, tcpflag::FIN | tcpflag::PSH | tcpflag::URG,
                    "xmas_scan");
    b.add_syn_burst(make_ipv4(10, 0, 0, 74), server, at(220), kBurstSyns, 9, 30000);
    b.add_ftp_bruteforce(make_ipv4(10, 0, 0, 75), server, at(230), kBruteAttempts, 1500000);
    // A slow sweep: one closed port every 2 s, so never more than 5 distinct ports per 10 s. Only the
    // engine's long-window rule (15 distinct ports in 5 min) can catch it, at about the 15th port.
    b.add_syn_sweep(make_ipv4(10, 0, 0, 76), server, at(260), 25, 20, 2 * kUsPerSec);
    b.add_ping(make_ipv4(10, 0, 2, 10), server, at(330), 3);  // keeps the clock running past the timeouts
    return b.finish();
}

// ---- output -------------------------------------------------------------------

void write_pcap(const Trace& t, std::ostream& out) {
    PcapWriter w(out);
    for (const TracePacket& p : t.packets) w.write(p.ts, p.data);
}

void write_truth_csv(const Trace& t, std::ostream& out) {
    out << "src,class,start_us,end_us\n";
    for (const TruthRow& r : t.truth) out << to_string(r.src) << ',' << r.cls << ',' << r.start << ',' << r.end << '\n';
}

bool parse_ipv4_string(const std::string& s, Ipv4& out) {
    unsigned parts[4];
    char dot;
    std::istringstream in(s);
    for (int i = 0; i < 4; ++i) {
        if (i > 0 && (!(in >> dot) || dot != '.')) return false;
        if (!(in >> parts[i]) || parts[i] > 255) return false;
    }
    out = make_ipv4(parts[0], parts[1], parts[2], parts[3]);
    return true;
}

bool read_truth_csv(std::istream& in, std::vector<TruthRow>& out) {
    std::string line;
    if (!std::getline(in, line)) return false;  // header
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::istringstream ls(line);
        std::string ip, cls, a, b;
        if (!std::getline(ls, ip, ',') || !std::getline(ls, cls, ',') || !std::getline(ls, a, ',') ||
            !std::getline(ls, b))
            return false;
        TruthRow r;
        if (!parse_ipv4_string(ip, r.src)) return false;
        try {
            r.start = std::stoull(a);
            r.end = std::stoull(b);
        } catch (...) {
            return false;
        }
        r.cls = cls;
        out.push_back(r);
    }
    return true;
}

}  // namespace wire
}  // namespace hp
