#pragma once
// Split C: Gateway. Namespace hp::gw.
//
// The gateway is the front door of the honeypot. It listens on the service ports, the trap
// ports and a "lure" range of extra ports. For every connection it
//   1. tells the detector (an Event of kind CONN_OPEN),
//   2. gets a Decision back,
//   3. routes: ALLOW / WATCH -> real service, REDIRECT -> decoy, BLOCK -> reset.
// One thread: run_once() is one turn of a poll() loop, call it in a loop.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "common/config.h"
#include "common/interfaces.h"
#include "nat/nat_table.h"
#include "net_compat/net_compat.h"

namespace hp {
namespace gw {

const char* version();

// Wall clock for live use: microseconds since 1970, never goes backwards.
// (Everything else in the project reads time from IClock, so tests use SimClock.)
class SystemClock : public IClock {
public:
    TimeUs now() override;

private:
    TimeUs last_ = 0;
};

struct GatewayConfig {
    std::string bind_ip = "127.0.0.1";          // gw.bind_ip
    std::vector<std::uint16_t> service_ports;   // gw.service_ports  (the protected service)
    std::vector<std::uint16_t> trap_ports;      // gw.trap_ports     (any visit is suspicious)
    std::vector<std::uint16_t> lure_ports;      // gw.lure_range     (extra open ports so sweeps are visible)
    std::uint16_t decoy_http_port = 9080;       // gw.decoy_http_port
    std::uint16_t decoy_ftp_port = 2121;        // gw.decoy_ftp_port
    std::string backend_ip = "127.0.0.1";       // gw.backend_ip
    std::uint16_t real_port = 18080;            // gw.real_port: where the real service listens
    bool run_real_stub = true;                  // gw.real_stub: serve the built-in stub on real_port
    int idle_timeout_s = 30;                    // gw.idle_timeout_s
    std::size_t max_sessions = 256;             // gw.max_sessions

    static GatewayConfig from_config(const Config& cfg);
};

class Gateway {
public:
    struct Stats {
        std::uint64_t accepted = 0;          // client connections seen on the front ports
        std::uint64_t to_real = 0;
        std::uint64_t to_decoy = 0;
        std::uint64_t dropped = 0;           // BLOCK
        std::uint64_t auth_attempts = 0;     // failed logins captured by decoys
        std::uint64_t backend_failures = 0;  // real service could not be reached
        std::uint64_t shed = 0;              // refused because too many sessions were open
    };

    Gateway(const GatewayConfig& cfg, IDetector& detector, ILogSink& sink, IClock& clock);
    ~Gateway();
    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;

    // Open all listeners. A port that cannot be bound is skipped (see failed_ports());
    // start() only fails if no front port could be opened at all.
    bool start(std::string& err);

    // One turn of the loop: wait up to timeout_ms, accept, move bytes, expire idle sessions.
    void run_once(int timeout_ms);

    // Close everything (writes a conn record for each session still open).
    void stop();

    // Called together with detector.tick(): about once a second and on every idle timeout.
    // This is where the engine's heartbeat goes when it lands.
    void set_idle_hook(std::function<void(TimeUs)> hook) { idle_hook_ = hook; }

    const std::vector<std::uint16_t>& failed_ports() const { return failed_ports_; }
    const Stats& stats() const { return stats_; }
    std::size_t open_sessions() const { return sessions_.size(); }
    const NatTable& nat() const { return nat_; }
    std::string summary() const;  // "front ports: ...; decoy ports: ...", for the start-up banner

private:
    enum class ListenerKind { FRONT, DECOY, STUB };
    struct Listener {
        net::Socket sock;
        std::uint16_t port;
        ListenerKind kind;
    };
    struct Session;

    bool open_listener(const std::string& ip, std::uint16_t port, ListenerKind kind, std::string& err);
    void accept_all(const Listener& l, TimeUs now);
    void on_client(const Listener& l, net::Socket sock, Ipv4 src, std::uint16_t sport, TimeUs now);
    void on_stub_client(net::Socket sock, Ipv4 src, std::uint16_t sport, TimeUs now);
    void pump(Session& s, TimeUs now);
    void drain_captures(Session& s, TimeUs now);
    void finish(Session& s, TimeUs now);
    void sweep(TimeUs now);
    void reap(TimeUs now);
    Decision ask(const Event& e);
    Event make_event(EventKind kind, TimeUs ts, Ipv4 src, std::uint16_t sport, std::uint16_t dport) const;
    void log_conn(Ipv4 src, std::uint16_t sport, std::uint16_t dport, Route route, std::uint64_t bytes, TimeUs now);
    std::uint16_t decoy_backend_port(std::uint16_t dport) const;

    GatewayConfig cfg_;
    IDetector& det_;
    ILogSink& sink_;
    IClock& clock_;
    NatTable nat_;
    std::vector<Listener> listeners_;
    std::vector<std::unique_ptr<Session>> sessions_;
    std::vector<std::uint16_t> failed_ports_;
    Ipv4 local_ip_;
    Stats stats_;
    TimeUs last_tick_ = 0;
    TimeUs last_sweep_ = 0;
    bool started_ = false;
    std::function<void(TimeUs)> idle_hook_;
};

}  // namespace gw
}  // namespace hp
