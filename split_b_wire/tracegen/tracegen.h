#pragma once
// Seeded, deterministic synthetic traffic with correct checksums and a ground-truth
// table (who is an attacker, who is benign, and when). Same seed, same bytes.
#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

#include "common/event.h"
#include "common/types.h"

namespace hp {
namespace wire {

using Bytes = std::vector<std::uint8_t>;

// ---- packet builders (Ethernet II + IPv4 + L4, checksums filled in) ----------
Bytes build_tcp_packet(Ipv4 src, Ipv4 dst, std::uint16_t sport, std::uint16_t dport, std::uint8_t flags,
                       std::uint32_t seq, std::uint32_t ack, const Bytes& payload = {});
Bytes build_udp_packet(Ipv4 src, Ipv4 dst, std::uint16_t sport, std::uint16_t dport, const Bytes& payload);
Bytes build_icmp_echo(Ipv4 src, Ipv4 dst, bool reply, std::uint16_t ident, std::uint16_t seq);
Bytes dns_query_payload(std::uint16_t id, const std::string& name);
Bytes dns_response_payload(std::uint16_t id, const std::string& name);
// ICMP destination unreachable (type 3) quoting the offending frame's IP header + 8 bytes.
Bytes build_icmp_unreachable(Ipv4 src, Ipv4 dst, std::uint8_t code, const Bytes& original_frame);

// ---- scenarios ---------------------------------------------------------------
struct TracePacket {
    TimeUs ts = 0;
    Bytes data;
};

struct TruthRow {
    Ipv4 src{};
    // Only the classes in the frozen ground-truth schema (Split A contract doc):
    // benign_web benign_dns benign_ping benign_multiport syn_sweep connect_scan fin_scan null_scan
    // xmas_scan ack_scan udp_scan syn_burst brute_force. The evaluator keys expected levels on them.
    std::string cls;
    TimeUs start = 0;
    TimeUs end = 0;
    bool is_attack() const { return cls.compare(0, 6, "benign") != 0; }
};

struct Trace {
    std::vector<TracePacket> packets;  // sorted by time
    std::vector<TruthRow> truth;
};

class TraceBuilder {
public:
    explicit TraceBuilder(std::uint32_t seed);

    void add_web_client(Ipv4 client, Ipv4 server, TimeUs t0);
    void add_dns_client(Ipv4 client, Ipv4 resolver, TimeUs t0, const std::string& name);
    void add_ping(Ipv4 client, Ipv4 server, TimeUs t0, int count);

    // n SYNs to consecutive ports starting at first_port. Open ports answer SYN-ACK
    // (80, 443, 8080), the rest RST+ACK. The scanner never completes a handshake.
    void add_syn_sweep(Ipv4 attacker, Ipv4 server, TimeUs t0, int n, std::uint16_t first_port, TimeUs gap);
    // Full handshake to each of n ports, then RST with no payload (every port open).
    void add_connect_scan(Ipv4 attacker, Ipv4 server, TimeUs t0, int n, std::uint16_t first_port, TimeUs gap);
    // Stateless flag scans: FIN (flags=FIN), NULL (0), XMAS (FIN|PSH|URG). Closed ports RST.
    void add_flag_scan(Ipv4 attacker, Ipv4 server, TimeUs t0, int n, std::uint16_t first_port, TimeUs gap,
                       std::uint8_t flags, const std::string& cls);

    // Benign client that completes and uses connections to n different ports (a service-hopping
    // app). Keep the range clear of the trap ports 2222, 2323, 3306, 5432, 8000, 8001. Looks like a sweep to an engine that counts every SYN, but never to one that waits
    // for handshakes to fail.
    void add_multiport_client(Ipv4 client, Ipv4 server, TimeUs t0, int n, std::uint16_t first_port, TimeUs gap);
    // SYN sweep against a firewall that silently drops: no reply at all.
    void add_filtered_syn_sweep(Ipv4 attacker, Ipv4 server, TimeUs t0, int n, std::uint16_t first_port, TimeUs gap);
    // UDP probes; with reply=true each draws ICMP port-unreachable, otherwise silence.
    void add_udp_scan(Ipv4 attacker, Ipv4 server, TimeUs t0, int n, std::uint16_t first_port, TimeUs gap, bool reply);
    // Bare ACKs to n ports; the server answers each with RST.
    void add_ack_scan(Ipv4 attacker, Ipv4 server, TimeUs t0, int n, std::uint16_t first_port, TimeUs gap);

    // A flood of SYNs at one port from successive source ports (class syn_burst); a closed port
    // answers each with RST. With the default engine config it needs 100+ SYNs in a few seconds:
    // the SYN-rate rule fires above 50 per window and a second fire is what reaches REDIRECT.
    void add_syn_burst(Ipv4 attacker, Ipv4 server, TimeUs t0, int n, std::uint16_t port, TimeUs gap);

    // FTP brute force (class brute_force): one control connection, `attempts` USER/PASS pairs each
    // rejected with "530 Login incorrect.", `gap` apart, then QUIT. The engine needs 5 failed
    // logins within 30 s, and the source turns each 530 that answers a PASS into an AUTH_ATTEMPT.
    void add_ftp_bruteforce(Ipv4 attacker, Ipv4 server, TimeUs t0, int attempts, TimeUs gap, std::uint16_t port = 21);
    // A benign FTP login: `typos` rejected passwords, then a successful one (230). Untruthed helper
    // for tests; the ground-truth schema has no benign FTP class.
    TimeUs add_ftp_login(Ipv4 client, Ipv4 server, TimeUs t0, int typos, std::uint16_t port = 21);

    Trace finish();

private:
    void emit(TimeUs ts, Bytes data);
    TimeUs tcp_session(Ipv4 c, Ipv4 s, std::uint16_t sp, std::uint16_t dp, TimeUs t0, std::size_t request_len);
    std::uint32_t rnd();
    std::uint16_t ephemeral();
    std::uint32_t state_;
    Trace trace_;
};

// The default demo trace: 6 benign clients plus a SYN sweeper (starts at +35 s) and a
// connect scanner (+50 s), both after the 30 s warm-up.
Trace make_mvp_trace(std::uint32_t seed);

// Every attack class in the ground-truth schema, for
// comparing the SYN hint modes and the tracker's hints (about 4 minutes): benign web/DNS/ping
// clients, a service-hopping benign client, and attackers using a closed-port SYN sweep (RST), a
// connect scan, a filtered SYN sweep (no reply), a UDP scan, an ACK scan, FIN/NULL/XMAS scans and
// a SYN burst, and an FTP brute force.
Trace make_compare_trace(std::uint32_t seed);

// ---- output ------------------------------------------------------------------
void write_pcap(const Trace& t, std::ostream& out);
void write_truth_csv(const Trace& t, std::ostream& out);
bool read_truth_csv(std::istream& in, std::vector<TruthRow>& out);
bool parse_ipv4_string(const std::string& s, Ipv4& out);

// Ports touched by the connect, UDP and ACK scans. With the default engine config a sweep fires at
// 10 distinct ports (+40, WATCH) and again at 20 (+40 more, REDIRECT), so a scan that must reach
// REDIRECT needs at least 20 ports; 15 only ever reaches WATCH (Split A contract doc, scenario 3).
constexpr int kScanPorts = 20;

// Failed logins in the compare trace's brute_force (the engine fires at 5 within 30 s).
constexpr int kBruteAttempts = 8;

// SYNs in the compare trace's syn_burst: the SYN-rate rule needs more than 50 in its window, twice.
constexpr int kBurstSyns = 120;

constexpr TimeUs kTraceEpochUs = 1700000000ull * kUsPerSec;  // so timestamps look like real captures

}  // namespace wire
}  // namespace hp
