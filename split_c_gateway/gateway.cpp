#include "gateway.h"

#include <algorithm>
#include <unordered_set>

#include "decoy/decoys.h"

namespace hp {
namespace gw {

namespace {

// Stop reading from one side when this much is already waiting to go out the other side.
const std::size_t kMaxBuffer = 64 * 1024;
const int kMaxAcceptsPerTurn = 64;

int rank(Action a) {
    switch (a) {
        case Action::ALLOW: return 0;
        case Action::WATCH: return 1;
        case Action::REDIRECT: return 2;
        case Action::BLOCK: return 3;
    }
    return 0;
}

// "7001-7030" -> 7001, 7002, ... 7030 (at most 200 ports)
std::vector<std::uint16_t> parse_range(const std::string& text) {
    std::vector<std::uint16_t> out;
    const std::size_t dash = text.find('-');
    if (dash == std::string::npos) return out;
    long a = 0;
    long b = 0;
    try {
        a = std::stol(text.substr(0, dash));
        b = std::stol(text.substr(dash + 1));
    } catch (...) {
        return out;
    }
    if (a < 1 || b > 65535 || a > b || b - a > 200) return out;
    for (long p = a; p <= b; ++p) out.push_back(static_cast<std::uint16_t>(p));
    return out;
}

// send what we can; false means the connection is broken
bool send_pending(net::Socket s, std::string& pending) {
    if (pending.empty()) return true;
    const long n = net::send_some(s, pending.data(), pending.size());
    if (n > 0) pending.erase(0, static_cast<std::size_t>(n));
    return n != net::kError;
}

}  // namespace

const char* version() { return "gateway 1.0 (poll loop, decoys, NAT table)"; }

TimeUs SystemClock::now() {
    TimeUs t = net::wall_clock_us();
    if (t < last_) t = last_;
    last_ = t;
    return t;
}

GatewayConfig GatewayConfig::from_config(const Config& cfg) {
    GatewayConfig c;
    c.bind_ip = cfg.get("gw.bind_ip", c.bind_ip);
    c.service_ports = cfg.get_ports("gw.service_ports");
    if (c.service_ports.empty()) c.service_ports.push_back(8080);
    c.trap_ports = cfg.get_ports("gw.trap_ports");
    c.lure_ports = parse_range(cfg.get("gw.lure_range", ""));
    c.decoy_http_port = static_cast<std::uint16_t>(cfg.get_int("gw.decoy_http_port", c.decoy_http_port));
    c.decoy_ftp_port = static_cast<std::uint16_t>(cfg.get_int("gw.decoy_ftp_port", c.decoy_ftp_port));
    c.backend_ip = cfg.get("gw.backend_ip", c.backend_ip);
    c.real_port = static_cast<std::uint16_t>(cfg.get_int("gw.real_port", c.real_port));
    c.run_real_stub = cfg.get_bool("gw.real_stub", c.run_real_stub);
    c.idle_timeout_s = static_cast<int>(cfg.get_int("gw.idle_timeout_s", c.idle_timeout_s));
    c.max_sessions = static_cast<std::size_t>(cfg.get_int("gw.max_sessions", static_cast<long long>(c.max_sessions)));
    return c;
}

// One client connection. Either it is relayed to a backend socket (the real service) or
// it is answered in-process by a Responder (decoys, and the built-in real-service stub).
struct Gateway::Session {
    net::Socket client = net::kInvalid;
    net::Socket backend = net::kInvalid;
    std::unique_ptr<Responder> responder;
    bool internal = false;  // the stub's end of a relayed connection: not a client, not logged

    Ipv4 src;
    std::uint16_t sport = 0;
    std::uint16_t dport = 0;  // the port the client asked for (not the decoy's port)
    Route route = Route::REAL;
    std::uint64_t nat_key = 0;
    TimeUs last_active = 0;

    std::string to_client;   // waiting to be sent to the client
    std::string to_backend;  // waiting to be sent to the backend
    bool client_eof = false;
    bool backend_eof = false;
    bool backend_shut = false;
    bool close_after_flush = false;
    bool dead = false;
    bool finished = false;
    std::uint32_t auth_count = 0;

    short rev_client = 0;  // what poll() reported this turn
    short rev_backend = 0;
};

Gateway::Gateway(const GatewayConfig& cfg, IDetector& detector, ILogSink& sink, IClock& clock)
    : cfg_(cfg), det_(detector), sink_(sink), clock_(clock) {}

Gateway::~Gateway() { stop(); }

// ---- start / stop --------------------------------------------------------------------------

bool Gateway::open_listener(const std::string& ip, std::uint16_t port, ListenerKind kind, std::string& err) {
    for (const Listener& l : listeners_) {
        if (l.port == port) return true;  // already listening (a port listed twice)
    }
    std::string why;
    const net::Socket s = net::listen_tcp(ip, port, why);
    if (s == net::kInvalid) {
        failed_ports_.push_back(port);
        err += "port " + std::to_string(port) + ": " + why + "; ";
        return false;
    }
    Listener l;
    l.sock = s;
    l.port = port;
    l.kind = kind;
    listeners_.push_back(l);
    return true;
}

bool Gateway::start(std::string& err) {
    if (!net::startup(err)) return false;
    started_ = true;

    std::uint32_t ip = 0;
    if (!net::parse_ipv4(cfg_.bind_ip, ip)) {
        err = "gw.bind_ip is not an IPv4 address: " + cfg_.bind_ip;
        return false;
    }
    local_ip_ = Ipv4{ip};

    std::string problems;
    for (std::uint16_t p : cfg_.service_ports) open_listener(cfg_.bind_ip, p, ListenerKind::FRONT, problems);
    for (std::uint16_t p : cfg_.trap_ports) open_listener(cfg_.bind_ip, p, ListenerKind::FRONT, problems);
    for (std::uint16_t p : cfg_.lure_ports) open_listener(cfg_.bind_ip, p, ListenerKind::FRONT, problems);
    open_listener(cfg_.bind_ip, cfg_.decoy_http_port, ListenerKind::DECOY, problems);
    open_listener(cfg_.bind_ip, cfg_.decoy_ftp_port, ListenerKind::DECOY, problems);
    // the stub listens on the backend address only, so it is never exposed on bind_ip
    if (cfg_.run_real_stub) open_listener(cfg_.backend_ip, cfg_.real_port, ListenerKind::STUB, problems);

    bool have_front = false;
    for (const Listener& l : listeners_) {
        if (l.kind == ListenerKind::FRONT) have_front = true;
    }
    if (!have_front) {
        err = "no front port could be opened: " + problems;
        return false;
    }
    err = problems;  // non-fatal: ports that were skipped
    return true;
}

void Gateway::stop() {
    const TimeUs now = clock_.now();
    for (auto& sp : sessions_) finish(*sp, now);
    sessions_.clear();
    for (Listener& l : listeners_) net::close_socket(l.sock);
    listeners_.clear();
    if (started_) {
        net::cleanup();
        started_ = false;
    }
}

std::string Gateway::summary() const {
    std::string front;
    std::string decoy;
    std::string stub;
    for (const Listener& l : listeners_) {
        const std::string p = std::to_string(l.port);
        if (l.kind == ListenerKind::FRONT) front += (front.empty() ? "" : ",") + p;
        if (l.kind == ListenerKind::DECOY) decoy += (decoy.empty() ? "" : ",") + p;
        if (l.kind == ListenerKind::STUB) stub = p;
    }
    return "front ports: " + front + " | decoy ports: " + decoy + " | real service stub: " + (stub.empty() ? "off" : stub);
}

// ---- helpers -------------------------------------------------------------------------------

Event Gateway::make_event(EventKind kind, TimeUs ts, Ipv4 src, std::uint16_t sport, std::uint16_t dport) const {
    Event e;
    e.ts = ts;
    e.kind = kind;
    e.proto = Proto::TCP;
    e.src = src;
    e.dst = local_ip_;
    e.sport = sport;
    e.dport = dport;
    return e;
}

// Same thing run_pipeline does in replay mode: log the event, ask the detector, log the
// decision if it is not ALLOW. The gateway has to do it itself because it needs the
// answer right now, before it decides where the connection goes.
Decision Gateway::ask(const Event& e) {
    sink_.write(to_log(e));
    const Decision d = det_.on_event(e);
    if (d.action != Action::ALLOW) sink_.write(to_log(d, e.ts));
    return d;
}

void Gateway::log_conn(Ipv4 src, std::uint16_t sport, std::uint16_t dport, Route route, std::uint64_t bytes,
                       TimeUs now) {
    LogRecord rec(now, "conn");
    rec.str("src", to_string(src)).num("client_port", sport).num("dport", dport).str("route", route_name(route)).num("bytes", bytes);
    sink_.write(rec);
}

std::uint16_t Gateway::decoy_backend_port(std::uint16_t dport) const {
    switch (decoy_kind_for_port(dport, cfg_.decoy_ftp_port)) {
        case DecoyKind::HTTP: return cfg_.decoy_http_port;
        case DecoyKind::FTP: return cfg_.decoy_ftp_port;
        case DecoyKind::BANNER: return 0;  // built in, no port of its own
    }
    return 0;
}

// ---- new connections -----------------------------------------------------------------------

void Gateway::accept_all(const Listener& l, TimeUs now) {
    for (int i = 0; i < kMaxAcceptsPerTurn; ++i) {
        std::uint32_t ip = 0;
        std::uint16_t port = 0;
        const net::Socket c = net::accept_conn(l.sock, ip, port);
        if (c == net::kInvalid) break;
        if (sessions_.size() >= cfg_.max_sessions) {
            ++stats_.shed;
            net::close_socket(c);
            continue;
        }
        if (l.kind == ListenerKind::STUB) {
            on_stub_client(c, Ipv4{ip}, port, now);
        } else {
            on_client(l, c, Ipv4{ip}, port, now);
        }
    }
}

void Gateway::on_stub_client(net::Socket sock, Ipv4 src, std::uint16_t sport, TimeUs now) {
    std::unique_ptr<Session> s(new Session());
    s->client = sock;
    s->internal = true;
    s->responder = make_real_service();
    s->src = src;
    s->sport = sport;
    s->last_active = now;
    sessions_.push_back(std::move(s));
}

void Gateway::on_client(const Listener& l, net::Socket sock, Ipv4 src, std::uint16_t sport, TimeUs now) {
    ++stats_.accepted;

    // 1. tell the detector, 2. get the decision
    Decision d = ask(make_event(EventKind::CONN_OPEN, now, src, sport, l.port));

    // A REDIRECT or BLOCK the detector gave earlier stays in force until its own `expires`,
    // even if this answer is weaker. A static allow-list entry still wins.
    Decision earlier;
    if (d.reason != Reason::ACL_ALLOW && nat_.sticky(src, now, earlier) && rank(earlier.action) > rank(d.action)) {
        d = earlier;
    }
    nat_.remember(d, now);

    // 3. route
    Route route = Route::REAL;
    if (d.action == Action::BLOCK) {
        route = Route::DROPPED;
    } else if (d.action == Action::REDIRECT || l.kind == ListenerKind::DECOY) {
        route = Route::DECOY;
    }

    if (route == Route::DROPPED) {
        ++stats_.dropped;
        log_conn(src, sport, l.port, route, 0, now);
        net::close_reset(sock);  // the client sees a RST
        return;
    }

    std::unique_ptr<Session> s(new Session());
    s->client = sock;
    s->src = src;
    s->sport = sport;
    s->dport = l.port;
    s->route = route;
    s->last_active = now;
    s->nat_key = NatTable::key(src, sport, l.port);

    NatEntry entry;
    entry.client = src;
    entry.client_port = sport;
    entry.dport = l.port;
    entry.route = route;
    entry.created = now;
    entry.last_seen = now;

    if (route == Route::DECOY) {
        ++stats_.to_decoy;
        s->responder = make_decoy(l.port, cfg_.decoy_ftp_port);
        entry.backend_port = decoy_backend_port(l.port);
        s->to_client = s->responder->greeting();
    } else {
        std::string err;
        const net::Socket b = net::connect_tcp(cfg_.backend_ip, cfg_.real_port, err);
        if (b == net::kInvalid) {
            ++stats_.backend_failures;
            log_conn(src, sport, l.port, route, 0, now);
            net::close_socket(sock);
            return;
        }
        ++stats_.to_real;
        s->backend = b;
        entry.backend_port = cfg_.real_port;
    }

    nat_.add(entry);
    Session* raw = s.get();
    sessions_.push_back(std::move(s));
    if (!send_pending(raw->client, raw->to_client)) raw->dead = true;  // send the banner right away
}

// ---- moving bytes ---------------------------------------------------------------------------

// Whatever a decoy wrote down becomes a `decoy` log record; a failed login also becomes an
// AUTH_ATTEMPT event for the detector (the engine uses those to spot brute forcing).
void Gateway::drain_captures(Session& s, TimeUs now) {
    if (!s.responder || s.responder->captures.empty()) return;
    std::vector<Capture> caps;
    caps.swap(s.responder->captures);
    for (const Capture& c : caps) {
        LogRecord rec(now, "decoy");
        rec.str("src", to_string(s.src)).str("service", c.service).str("detail", c.detail);
        sink_.write(rec);
        if (c.auth_attempt && !s.internal) {
            ++s.auth_count;
            ++stats_.auth_attempts;
            Event e = make_event(EventKind::AUTH_ATTEMPT, now, s.src, s.sport, s.dport);
            e.aux = s.auth_count;
            // the connection stays on the decoy whatever the answer is; we only keep the ban current
            nat_.remember(ask(e), now);
        }
    }
}

void Gateway::pump(Session& s, TimeUs now) {
    char buf[4096];
    std::uint64_t in_bytes = 0;
    std::uint64_t out_bytes = 0;
    s.last_active = now;

    // client -> us
    if (!s.client_eof && (s.rev_client & (net::kIn | net::kErr))) {
        const long n = net::recv_some(s.client, buf, sizeof buf);
        if (n > 0) {
            in_bytes += static_cast<std::uint64_t>(n);
            if (s.responder) {
                std::string out;
                const bool keep = s.responder->on_data(std::string(buf, static_cast<std::size_t>(n)), out);
                out_bytes += out.size();
                s.to_client += out;
                drain_captures(s, now);
                if (!keep) s.close_after_flush = true;
            } else {
                s.to_backend.append(buf, static_cast<std::size_t>(n));
            }
        } else if (n == 0) {
            s.client_eof = true;
        } else if (n == net::kError) {
            s.dead = true;
            return;
        }
    }

    // backend -> us
    if (s.backend != net::kInvalid && !s.backend_eof && (s.rev_backend & (net::kIn | net::kErr))) {
        const long n = net::recv_some(s.backend, buf, sizeof buf);
        if (n > 0) {
            out_bytes += static_cast<std::uint64_t>(n);
            s.to_client.append(buf, static_cast<std::size_t>(n));
        } else if (n == 0) {
            s.backend_eof = true;
        } else if (n == net::kError) {
            s.dead = true;
            return;
        }
    }

    // us -> both sides (non-blocking, so just try; what does not fit waits for POLLOUT)
    if (!send_pending(s.client, s.to_client)) {
        s.dead = true;
        return;
    }
    if (s.backend != net::kInvalid && !send_pending(s.backend, s.to_backend)) {
        s.dead = true;
        return;
    }

    if (!s.internal) nat_.touch(s.nat_key, now, in_bytes, out_bytes);

    // is this connection finished?
    if (s.responder) {
        if ((s.client_eof || s.close_after_flush) && s.to_client.empty()) s.dead = true;
    } else {
        // the client is done sending: pass the FIN on, but keep reading the reply
        if (s.client_eof && s.to_backend.empty() && !s.backend_shut) {
            net::shutdown_write(s.backend);
            s.backend_shut = true;
        }
        if (s.backend_eof && s.to_client.empty()) s.dead = true;
    }
}

void Gateway::finish(Session& s, TimeUs now) {
    if (s.finished) return;
    s.finished = true;
    if (!s.internal) {
        const NatEntry* e = nat_.find(s.nat_key);
        const std::uint64_t bytes = e ? e->bytes_in + e->bytes_out : 0;
        log_conn(s.src, s.sport, s.dport, s.route, bytes, now);
        nat_.remove(s.nat_key);
    }
    if (s.client != net::kInvalid) net::close_socket(s.client);
    if (s.backend != net::kInvalid) net::close_socket(s.backend);
    s.client = net::kInvalid;
    s.backend = net::kInvalid;
}

void Gateway::sweep(TimeUs now) {
    const TimeUs idle = static_cast<TimeUs>(cfg_.idle_timeout_s) * kUsPerSec;
    std::unordered_set<std::uint64_t> idle_keys;
    for (std::uint64_t k : nat_.find_idle(now, idle)) idle_keys.insert(k);
    for (auto& sp : sessions_) {
        Session& s = *sp;
        bool is_idle = false;
        if (s.internal) {
            is_idle = now > s.last_active && now - s.last_active > idle;
        } else {
            is_idle = idle_keys.count(s.nat_key) != 0;
        }
        if (is_idle) s.dead = true;
    }
    nat_.forget_expired(now);
}

void Gateway::reap(TimeUs now) {
    for (auto& sp : sessions_) {
        if (sp->dead) finish(*sp, now);
    }
    sessions_.erase(std::remove_if(sessions_.begin(), sessions_.end(),
                                   [](const std::unique_ptr<Session>& s) { return s->dead; }),
                    sessions_.end());
}

// ---- the loop -------------------------------------------------------------------------------

void Gateway::run_once(int timeout_ms) {
    if (listeners_.empty()) return;

    // Build the poll list: every listener, then the client side and backend side of every
    // session. A side is left out when there is nothing to read or write on it (otherwise a
    // closed socket would wake poll() again and again).
    struct Slot {
        Session* s;
        bool backend;
    };
    std::vector<net::PollItem> items;
    std::vector<Slot> slots;

    for (const Listener& l : listeners_) {
        net::PollItem it;
        it.fd = l.sock;
        it.events = net::kIn;
        items.push_back(it);
    }
    for (auto& sp : sessions_) {
        Session& s = *sp;
        s.rev_client = 0;
        s.rev_backend = 0;
        short ce = 0;
        if (!s.client_eof && !s.close_after_flush && s.to_backend.size() < kMaxBuffer) ce |= net::kIn;
        if (!s.to_client.empty()) ce |= net::kOut;
        if (ce != 0) {
            net::PollItem it;
            it.fd = s.client;
            it.events = ce;
            items.push_back(it);
            slots.push_back(Slot{&s, false});
        }
        if (s.backend != net::kInvalid) {
            short be = 0;
            if (!s.backend_eof && s.to_client.size() < kMaxBuffer) be |= net::kIn;
            if (!s.to_backend.empty()) be |= net::kOut;
            if (be != 0) {
                net::PollItem it;
                it.fd = s.backend;
                it.events = be;
                items.push_back(it);
                slots.push_back(Slot{&s, true});
            }
        }
    }

    const int ready = net::poll_sockets(items.data(), items.size(), timeout_ms);
    const TimeUs now = clock_.now();

    if (ready > 0) {
        for (std::size_t k = 0; k < slots.size(); ++k) {
            const short r = items[listeners_.size() + k].revents;
            if (slots[k].backend)
                slots[k].s->rev_backend = r;
            else
                slots[k].s->rev_client = r;
        }
        for (std::size_t i = 0; i < listeners_.size(); ++i) {
            if (items[i].revents & (net::kIn | net::kErr)) accept_all(listeners_[i], now);
        }
        for (auto& sp : sessions_) {
            if (sp->rev_client != 0 || sp->rev_backend != 0) pump(*sp, now);
        }
    }

    // Housekeeping: the detector needs tick() even when no traffic comes in, otherwise
    // bans never expire. On a timeout, and at least once a second when busy.
    if (ready <= 0 || now - last_tick_ >= kUsPerSec) {
        det_.tick(now);
        if (idle_hook_) idle_hook_(now);
        last_tick_ = now;
    }
    if (now - last_sweep_ >= kUsPerSec) {
        sweep(now);
        last_sweep_ = now;
    }
    reap(now);
}

}  // namespace gw
}  // namespace hp
