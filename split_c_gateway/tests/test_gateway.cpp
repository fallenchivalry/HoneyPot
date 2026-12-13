// Gateway integration tests: a real Gateway on loopback ports, real client sockets, and
// ThresholdDetector (the mock) as the detector. The test and the gateway share one thread:
// the test calls run_once() in between its own sends and reads.
#include <string>
#include <vector>

#include "common/hp_test.h"
#include "common/mocks/sim_clock.h"
#include "common/mocks/sinks.h"
#include "common/mocks/threshold_detector.h"
#include "gateway.h"
#include "net_compat/net_compat.h"

using namespace hp;
using namespace hp::gw;

HP_TEST(gateway_scaffold_links) { HP_CHECK(std::string(version()).size() > 0); }

// ---- test helpers ---------------------------------------------------------------------------

struct Ports {
    std::uint16_t service, trap, http_decoy, ftp_decoy, real;
    std::vector<std::uint16_t> lure;
};

// Ask the OS for free ports. All of them are held open at once so we never get one twice.
static Ports make_ports(std::size_t lure_count = 0) {
    std::string err;
    net::startup(err);
    std::vector<net::Socket> held;
    std::vector<std::uint16_t> p;
    for (std::size_t i = 0; i < 5 + lure_count; ++i) {
        const net::Socket s = net::listen_tcp("127.0.0.1", 0, err);
        p.push_back(net::local_port(s));
        held.push_back(s);
    }
    for (net::Socket s : held) net::close_socket(s);
    Ports out;
    out.service = p[0];
    out.trap = p[1];
    out.http_decoy = p[2];
    out.ftp_decoy = p[3];
    out.real = p[4];
    for (std::size_t i = 0; i < lure_count; ++i) out.lure.push_back(p[5 + i]);
    return out;
}

static GatewayConfig make_config(const Ports& p) {
    GatewayConfig c;
    c.service_ports.push_back(p.service);
    c.trap_ports.push_back(p.trap);
    c.lure_ports = p.lure;
    c.decoy_http_port = p.http_decoy;
    c.decoy_ftp_port = p.ftp_decoy;
    c.real_port = p.real;
    return c;
}

static net::Socket dial(std::uint16_t port, const char* from = "127.0.0.9") {
    std::string err;
    return net::connect_tcp("127.0.0.1", port, err, from);
}

static bool contains(const std::string& hay, const std::string& needle) { return hay.find(needle) != std::string::npos; }

static void pump(Gateway& gw, int turns) {
    for (int i = 0; i < turns; ++i) gw.run_once(5);
}

// Send `request`, then keep running the gateway and reading until the connection closes or
// `until` shows up in the reply. Returns everything received.
static std::string talk(Gateway& gw, net::Socket c, const std::string& request, const std::string& until = "") {
    if (!request.empty()) net::send_some(c, request.data(), request.size());
    std::string got;
    for (int turn = 0; turn < 200; ++turn) {
        gw.run_once(5);
        char buf[2048];
        for (;;) {
            const long n = net::recv_some(c, buf, sizeof buf);
            if (n > 0) {
                got.append(buf, static_cast<std::size_t>(n));
                continue;
            }
            if (n == 0 || n == net::kError) return got;  // closed
            break;                                       // nothing more right now
        }
        if (!until.empty() && contains(got, until)) return got;
    }
    return got;
}

static const char* kGet = "GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: test\r\n\r\n";

// first record of `type` whose field `key` contains `needle` (key == "" matches any record of that type)
static const LogRecord* find_rec(const VectorSink& sink, const std::string& type, const std::string& key = "",
                                 const std::string& needle = "") {
    for (const LogRecord& r : sink.records) {
        if (r.type != type) continue;
        if (key.empty()) return &r;
        const LogRecord::Field* f = r.find(key);
        if (f != nullptr && contains(f->value, needle)) return &r;
    }
    return nullptr;
}

// Remembers every event, then lets the real mock decide.
class RecordingDetector : public IDetector {
public:
    explicit RecordingDetector(IDetector& inner) : inner_(inner) {}
    Decision on_event(const Event& e) override {
        events.push_back(e);
        return inner_.on_event(e);
    }
    void tick(TimeUs now) override {
        ++ticks;
        inner_.tick(now);
    }
    std::vector<Event> events;
    int ticks = 0;

private:
    IDetector& inner_;
};

// REDIRECT with a 60 s ban for the first event, ALLOW for everything after.
class ForgetfulDetector : public IDetector {
public:
    Decision on_event(const Event& e) override {
        Decision d;
        d.src = e.src;
        if (calls++ == 0) {
            d.action = Action::REDIRECT;
            d.reason = Reason::TRAP_HIT;
            d.expires = e.ts + 60 * kUsPerSec;
        }
        return d;
    }
    void tick(TimeUs) override {}
    int calls = 0;
};

class BlockEverything : public IDetector {
public:
    Decision on_event(const Event& e) override {
        Decision d;
        d.src = e.src;
        d.action = Action::BLOCK;
        d.reason = Reason::ACL_BLOCK;
        return d;
    }
    void tick(TimeUs) override {}
};

// ---- the tests ------------------------------------------------------------------------------

HP_TEST(benign_client_is_relayed_to_the_real_service) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector det({p.trap}, 10);
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    const net::Socket c = dial(p.service);
    const std::string reply = talk(gw, c, kGet);
    net::close_socket(c);
    pump(gw, 3);

    HP_CHECK(contains(reply, "Internal Portal"));
    HP_CHECK(!contains(reply, "Admin Console"));
    const LogRecord* conn = find_rec(sink, "conn", "route", "real");
    HP_CHECK(conn != nullptr);
    if (conn != nullptr) {
        HP_CHECK(conn->find("bytes") != nullptr && conn->find("bytes")->value != "0");
        HP_CHECK_EQ(conn->find("src")->value, std::string("127.0.0.9"));
        HP_CHECK_EQ(conn->find("dport")->value, std::to_string(p.service));
    }
    HP_CHECK(find_rec(sink, "decision") == nullptr);  // nothing suspicious happened
    HP_CHECK_EQ(gw.stats().to_real, 1u);
    HP_CHECK_EQ(gw.open_sessions(), static_cast<std::size_t>(0));
}

HP_TEST(trap_port_hit_is_redirected_to_the_http_decoy) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector det({p.trap}, 10);
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    const net::Socket c = dial(p.trap, "127.0.0.2");
    const std::string reply = talk(gw, c, "GET /admin HTTP/1.1\r\nUser-Agent: nikto\r\n\r\n");
    net::close_socket(c);
    pump(gw, 3);

    HP_CHECK(contains(reply, "Admin Console"));
    const LogRecord* decoy = find_rec(sink, "decoy", "detail", "/admin");
    HP_CHECK(decoy != nullptr);
    if (decoy != nullptr) HP_CHECK(contains(decoy->find("detail")->value, "nikto"));
    HP_CHECK(find_rec(sink, "decision", "action", "REDIRECT") != nullptr);
    HP_CHECK(find_rec(sink, "decision", "reason", "TRAP_HIT") != nullptr);
    HP_CHECK(find_rec(sink, "event", "kind", "CONN_OPEN") != nullptr);
    HP_CHECK(find_rec(sink, "conn", "route", "decoy") != nullptr);
    HP_CHECK_EQ(gw.stats().to_decoy, 1u);
}

HP_TEST(the_event_tells_the_detector_the_port_the_client_asked_for) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector inner({p.trap}, 10);
    RecordingDetector det(inner);
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    const net::Socket c = dial(p.trap, "127.0.0.2");
    talk(gw, c, kGet);
    net::close_socket(c);

    HP_CHECK(!det.events.empty());
    if (!det.events.empty()) {
        const Event& e = det.events[0];
        HP_CHECK(e.kind == EventKind::CONN_OPEN);
        HP_CHECK(e.proto == Proto::TCP);
        HP_CHECK(e.src == make_ipv4(127, 0, 0, 2));
        HP_CHECK_EQ(e.dport, p.trap);  // the trap port, not the decoy's port
        HP_CHECK_EQ(e.ts, static_cast<TimeUs>(1000 * kUsPerSec));
    }
    for (const Event& e : det.events) HP_CHECK(e.kind != EventKind::CONN_CLOSE && e.kind != EventKind::PAYLOAD_HINT);
}

HP_TEST(a_flagged_source_is_redirected_everywhere_and_others_are_not) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector det({p.trap}, 10);
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    const net::Socket a = dial(p.trap, "127.0.0.2");  // the scanner trips the trap
    talk(gw, a, kGet);
    net::close_socket(a);

    const net::Socket b = dial(p.service, "127.0.0.2");  // now even the service port goes to the decoy
    const std::string scanner_reply = talk(gw, b, kGet);
    net::close_socket(b);

    const net::Socket c = dial(p.service, "127.0.0.9");  // somebody else is fine
    const std::string benign_reply = talk(gw, c, kGet);
    net::close_socket(c);

    HP_CHECK(contains(scanner_reply, "Admin Console"));
    HP_CHECK(contains(benign_reply, "Internal Portal"));
}

HP_TEST(a_port_sweep_over_the_lure_ports_ends_at_the_decoy) {
    const Ports p = make_ports(5);
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector det({}, 4);  // flag at the 4th distinct port
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    std::vector<std::string> replies;
    for (int i = 0; i < 5; ++i) {
        const net::Socket c = dial(p.lure[static_cast<std::size_t>(i)], "127.0.0.2");
        replies.push_back(talk(gw, c, kGet));
        net::close_socket(c);
    }
    HP_CHECK(contains(replies[0], "Internal Portal"));
    HP_CHECK(contains(replies[2], "Internal Portal"));
    HP_CHECK(contains(replies[3], "Admin Console"));  // the 4th distinct port trips the sweep rule
    HP_CHECK(contains(replies[4], "Admin Console"));
    HP_CHECK(find_rec(sink, "decision", "reason", "PORT_SWEEP") != nullptr);
}

HP_TEST(ftp_decoy_records_logins_and_reports_auth_attempts) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector inner({p.trap}, 10);
    RecordingDetector det(inner);
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    const net::Socket c = dial(p.ftp_decoy, "127.0.0.4");
    const std::string banner = talk(gw, c, "", "220");
    HP_CHECK(contains(banner, "vsFTPd"));
    const std::string r = talk(gw, c, "USER root\r\nPASS toor\r\nUSER admin\r\nPASS admin\r\n", "530 Login incorrect.\r\n331");
    HP_CHECK(contains(r, "331"));
    talk(gw, c, "QUIT\r\n");
    net::close_socket(c);
    pump(gw, 3);

    const LogRecord* first = find_rec(sink, "decoy", "detail", "pass=toor");
    HP_CHECK(first != nullptr);
    if (first != nullptr) {
        HP_CHECK_EQ(first->find("service")->value, std::string("ftp"));
        HP_CHECK(contains(first->find("detail")->value, "user=root"));
    }
    HP_CHECK(find_rec(sink, "decoy", "detail", "pass=admin") != nullptr);

    int attempts = 0;
    for (const Event& e : det.events) {
        if (e.kind != EventKind::AUTH_ATTEMPT) continue;
        ++attempts;
        HP_CHECK(e.src == make_ipv4(127, 0, 0, 4));
        HP_CHECK_EQ(e.dport, p.ftp_decoy);
        HP_CHECK_EQ(e.aux, static_cast<std::uint32_t>(attempts));  // 1, 2, ...
    }
    HP_CHECK_EQ(attempts, 2);
    HP_CHECK_EQ(gw.stats().auth_attempts, 2u);
}

HP_TEST(http_login_attempts_on_the_decoy_are_auth_attempts_too) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector inner({p.trap}, 10);
    RecordingDetector det(inner);
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    const std::string body = "username=admin&password=letmein";
    const net::Socket c = dial(p.http_decoy, "127.0.0.5");
    talk(gw, c, "POST /login HTTP/1.1\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    net::close_socket(c);

    HP_CHECK(find_rec(sink, "decoy", "detail", "pass=letmein") != nullptr);
    bool saw_auth = false;
    for (const Event& e : det.events) saw_auth = saw_auth || e.kind == EventKind::AUTH_ATTEMPT;
    HP_CHECK(saw_auth);
}

HP_TEST(banner_decoy_on_a_non_http_trap_port) {
    Ports p = make_ports();
    p.trap = 2323;  // telnet look-alike; the port number picks the decoy
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector det({p.trap}, 10);
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    if (!gw.start(err) || !gw.failed_ports().empty()) return;  // 2323 busy on this machine: skip

    const net::Socket c = dial(p.trap, "127.0.0.2");
    const std::string banner = talk(gw, c, "", "login:");
    HP_CHECK(contains(banner, "login:"));
    talk(gw, c, "root\r\n");
    net::close_socket(c);
    const LogRecord* rec = find_rec(sink, "decoy", "service", "telnet");
    HP_CHECK(rec != nullptr);
    if (rec != nullptr) HP_CHECK(contains(rec->find("detail")->value, "root"));
}

HP_TEST(block_resets_the_connection) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    BlockEverything det;
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    const net::Socket c = dial(p.service, "127.0.0.3");
    const std::string reply = talk(gw, c, kGet);
    net::close_socket(c);

    HP_CHECK(reply.empty());
    HP_CHECK(find_rec(sink, "conn", "route", "dropped") != nullptr);
    HP_CHECK_EQ(gw.stats().dropped, 1u);
    HP_CHECK_EQ(gw.stats().to_real, 0u);
    HP_CHECK_EQ(gw.open_sessions(), static_cast<std::size_t>(0));
}

HP_TEST(an_earlier_redirect_stays_in_force_until_it_expires) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ForgetfulDetector det;  // says REDIRECT once, then ALLOW forever
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    net::Socket c = dial(p.service, "127.0.0.6");
    HP_CHECK(contains(talk(gw, c, kGet), "Admin Console"));
    net::close_socket(c);

    clock.advance(10 * kUsPerSec);  // still inside the 60 s ban: the detector says ALLOW, the table remembers
    c = dial(p.service, "127.0.0.6");
    HP_CHECK(contains(talk(gw, c, kGet), "Admin Console"));
    net::close_socket(c);

    clock.advance(100 * kUsPerSec);  // ban over
    c = dial(p.service, "127.0.0.6");
    HP_CHECK(contains(talk(gw, c, kGet), "Internal Portal"));
    net::close_socket(c);
}

HP_TEST(idle_connections_are_closed_after_the_timeout) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector det({p.trap}, 10);
    GatewayConfig cfg = make_config(p);
    cfg.idle_timeout_s = 30;
    Gateway gw(cfg, det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    const net::Socket c = dial(p.trap, "127.0.0.2");  // connects and says nothing
    pump(gw, 5);
    HP_CHECK_EQ(gw.open_sessions(), static_cast<std::size_t>(1));

    clock.advance(31 * kUsPerSec);
    pump(gw, 3);
    HP_CHECK_EQ(gw.open_sessions(), static_cast<std::size_t>(0));
    HP_CHECK(find_rec(sink, "conn", "route", "decoy") != nullptr);

    char buf[16];
    long n = net::kWouldBlock;
    for (int i = 0; i < 50 && n == net::kWouldBlock; ++i) n = net::recv_some(c, buf, sizeof buf);
    HP_CHECK(n == 0 || n == net::kError);  // we were hung up on
    net::close_socket(c);
}

HP_TEST(tick_reaches_the_detector_even_when_nothing_happens) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector inner({p.trap}, 10);
    RecordingDetector det(inner);
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    int hook_calls = 0;
    gw.set_idle_hook([&hook_calls](TimeUs) { ++hook_calls; });
    pump(gw, 3);  // nobody connects
    HP_CHECK(det.ticks >= 3);
    HP_CHECK(hook_calls >= 3);
}

HP_TEST(a_port_that_cannot_be_bound_is_skipped_not_fatal) {
    const Ports p = make_ports();
    std::string err;
    const net::Socket squatter = net::listen_tcp("127.0.0.1", p.trap, err);  // someone else is on the trap port
    HP_CHECK(squatter != net::kInvalid);

    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector det({p.trap}, 10);
    Gateway gw(make_config(p), det, sink, clock);
    HP_CHECK(gw.start(err));
    HP_CHECK_EQ(gw.failed_ports().size(), static_cast<std::size_t>(1));
    HP_CHECK_EQ(gw.failed_ports()[0], p.trap);
    HP_CHECK(contains(err, std::to_string(p.trap)));
    net::close_socket(squatter);
}

HP_TEST(start_fails_when_no_front_port_can_be_opened) {
    const Ports p = make_ports();
    std::string err;
    const net::Socket squatter = net::listen_tcp("127.0.0.1", p.service, err);
    GatewayConfig cfg = make_config(p);
    cfg.trap_ports.clear();

    SimClock clock;
    VectorSink sink;
    ThresholdDetector det;
    Gateway gw(cfg, det, sink, clock);
    HP_CHECK(!gw.start(err));
    net::close_socket(squatter);
}

HP_TEST(stopping_logs_the_connections_still_open) {
    const Ports p = make_ports();
    SimClock clock(1000 * kUsPerSec);
    VectorSink sink;
    ThresholdDetector det({p.trap}, 10);
    Gateway gw(make_config(p), det, sink, clock);
    std::string err;
    HP_CHECK(gw.start(err));

    const net::Socket c = dial(p.trap, "127.0.0.2");
    pump(gw, 5);
    HP_CHECK(find_rec(sink, "conn") == nullptr);  // still open, nothing logged yet
    gw.stop();
    HP_CHECK(find_rec(sink, "conn", "route", "decoy") != nullptr);
    net::close_socket(c);
}

HP_TEST_MAIN()
