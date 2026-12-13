// Integration point. Each SEAM below is the ONLY edit needed when a split lands.
#include <algorithm>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "app/pipeline.h"
#include "common/config.h"
#include "common/mocks/scripted_source.h"
#include "common/mocks/sinks.h"
#include "common/mocks/threshold_detector.h"

#ifdef HP_HAVE_A
#include "core.h"
#include "engine/engine.h"
#endif
#ifdef HP_HAVE_B
#include "pcap/pcap_source.h"
#include "wire.h"
#endif
#ifdef HP_HAVE_C
#include "gateway.h"
#endif

using namespace hp;

static void print_usage() {
    std::puts(
        "usage: hp_app [--demo | --replay <trace.pcap> | --gateway | --both | --version]\n"
        "  --demo     synthetic scan + benign traffic through the mock pipeline (default)\n"
        "  --replay   <trace.pcap>  Split B pcap source -> detector -> JSONL log on stdout\n"
        "  --gateway  Split C gateway with the detector\n"
        "             [--log file] [--config file] [--seconds n]   (Ctrl+C stops it)\n"
        "  --both     replay and gateway together           (not wired yet)\n");
}

static void print_version() {
    std::puts("hp_app (scaffold); linked splits:");
#ifdef HP_HAVE_A
    std::printf("  A: %s\n", core::version());
#endif
#ifdef HP_HAVE_B
    std::printf("  B: %s\n", wire::version());
#endif
#ifdef HP_HAVE_C
    std::printf("  C: %s\n", gw::version());
#endif
#ifdef HP_OWN_DS
    std::puts("  seam: HP_OWN_DS=ON (B and C should use hp::core structures)");
#endif
}

static Ipv4 scanner_ip() { return make_ipv4(10, 0, 0, 5); }
static Ipv4 benign_ip() { return make_ipv4(10, 0, 0, 9); }

// Synthetic traffic: one scanner sweeping 20 ports, one benign client.
static std::vector<Event> demo_events() {
    const Ipv4 scanner = scanner_ip(), benign = benign_ip(), server = make_ipv4(10, 0, 0, 1);
    std::vector<Event> evs;
    for (std::uint16_t p = 1; p <= 20; ++p) evs.push_back(make_syn(p * 100000ull, scanner, server, 40000, p));
    for (int i = 0; i < 3; ++i) evs.push_back(make_conn_open(250000ull + i * 1000000ull, benign, server, 50000, 8080));
    std::stable_sort(evs.begin(), evs.end(), [](const Event& a, const Event& b) { return a.ts < b.ts; });
    return evs;
}

// Passes every call through to the real detector and remembers the strictest action
// each source received, so the demo can assert on outcomes instead of just "something fired".
class RecordingDetector : public IDetector {
public:
    explicit RecordingDetector(IDetector& inner) : inner_(inner) {}
    Decision on_event(const Event& e) override {
        const Decision d = inner_.on_event(e);
        Action& worst = worst_[e.src.v];  // value-initialised to Action::ALLOW
        if (d.action > worst) worst = d.action;
        return d;
    }
    void tick(TimeUs now) override { inner_.tick(now); }
    Action worst(Ipv4 src) const {
        const auto it = worst_.find(src.v);
        return it == worst_.end() ? Action::ALLOW : it->second;
    }

private:
    IDetector& inner_;
    std::unordered_map<std::uint32_t, Action> worst_;
};

static int run_demo() {
    Config cfg;
    cfg.load("config/honeypot.cfg");  // optional; defaults apply if missing

    // SEAM 1 (detector): Split A's engine when linked, the mock otherwise.
#ifdef HP_HAVE_A
    // The engine reads only core.* keys, so inject the trap ports that live under gw.*.
    core::EngineConfig ecfg = core::EngineConfig::from_config(cfg);
    ecfg.trap_ports = cfg.get_ports("gw.trap_ports");
    for (const std::string& bad : ecfg.acl_rejected)  // bad CIDR entries are skipped, never fatal
        std::fprintf(stderr, "config: ignoring bad ACL entry '%s'\n", bad.c_str());
    core::Engine engine(ecfg);
    IDetector& inner = engine;
#else
    ThresholdDetector mock(cfg.get_ports("gw.trap_ports"),
                           static_cast<std::size_t>(cfg.get_int("core.port_sweep_distinct", 10)));
    IDetector& inner = mock;
#endif
    RecordingDetector detector(inner);

    // SEAM 2 (source): replace ScriptedSource with wire::PcapFileSource for --replay.
    ScriptedSource source(demo_events());

    // SEAM 3 (sink): JsonlSink is the contract's sink; the dashboard tails this output.
    JsonlSink sink(std::cout);

    // The engine has no sink of its own, so the app writes its "stat" records (the dashboard
    // counters read them): one per second of event time here, plus a final one at the end.
    // Gateway mode calls heartbeat.poll(now) from its poll loop instead.
#ifdef HP_HAVE_A
    Heartbeat heartbeat(1 * kUsPerSec, [&](TimeUs t) { sink.write(engine.stats_record(t)); });
    const PipelineStats s = run_pipeline(source, detector, sink, &heartbeat);
#else
    const PipelineStats s = run_pipeline(source, detector, sink);
#endif
    std::fprintf(stderr, "demo: %llu events, %llu flagged decisions\n",
                 static_cast<unsigned long long>(s.events), static_cast<unsigned long long>(s.flagged));

    // Smoke test with teeth: the scanner must end at the decoy, the benign client must never be flagged.
    const Action scan = detector.worst(scanner_ip());
    const Action benign = detector.worst(benign_ip());
    const bool ok = scan >= Action::REDIRECT && benign == Action::ALLOW;
    if (!ok)
        std::fprintf(stderr, "demo FAILED: scanner strictest action %d (want >= REDIRECT), benign %d (want ALLOW)\n",
                     static_cast<int>(scan), static_cast<int>(benign));
    return ok ? 0 : 1;
}

#ifdef HP_HAVE_C
// ---- gateway mode (Split C) ------------------------------------------------------------------
// Ctrl+C sets this flag; the loop below checks it. (A signal handler can only reach a global.)
static volatile std::sig_atomic_t g_stop = 0;
static void on_signal(int) { g_stop = 1; }

static int run_gateway(int argc, char** argv) {
    std::string log_path = "data/gateway.jsonl";
    std::string cfg_path = "config/honeypot.cfg";
    long seconds = 0;  // 0 = run until Ctrl+C
    for (int i = 2; i < argc; ++i) {
        const bool has_value = i + 1 < argc;
        if (std::strcmp(argv[i], "--log") == 0 && has_value) {
            log_path = argv[++i];
        } else if (std::strcmp(argv[i], "--config") == 0 && has_value) {
            cfg_path = argv[++i];
        } else if (std::strcmp(argv[i], "--seconds") == 0 && has_value) {
            seconds = std::atol(argv[++i]);
        } else {
            std::fprintf(stderr, "unknown or incomplete option: %s\n", argv[i]);
            return 2;
        }
    }

    Config cfg;
    if (!cfg.load(cfg_path)) std::fprintf(stderr, "note: %s not found, using defaults\n", cfg_path.c_str());
    const gw::GatewayConfig gcfg = gw::GatewayConfig::from_config(cfg);

    // SEAM 1 (detector): Split A's engine when linked, the mock otherwise. The engine never reads
    // gw.* keys, so the app injects the trap ports (same as --demo and --replay).
#ifdef HP_HAVE_A
    core::EngineConfig ecfg = core::EngineConfig::from_config(cfg);
    ecfg.trap_ports = gcfg.trap_ports;
    for (const std::string& bad : ecfg.acl_rejected)
        std::fprintf(stderr, "config: ignoring bad ACL entry '%s'\n", bad.c_str());
    core::Engine detector(ecfg);
#else
    ThresholdDetector detector(gcfg.trap_ports, static_cast<std::size_t>(cfg.get_int("core.port_sweep_distinct", 10)));
#endif

    // SEAM 3 (sink): JsonlSink as always. unitbuf flushes after every record so the
    // dashboard sees records as they happen instead of in 4 KB chunks.
    std::ofstream log_file(log_path, std::ios::app);
    if (!log_file) {
        std::fprintf(stderr, "cannot open log file %s (does its folder exist?)\n", log_path.c_str());
        return 1;
    }
    log_file << std::unitbuf;
    JsonlSink sink(log_file);

    gw::SystemClock clock;
    gw::Gateway gateway(gcfg, detector, sink, clock);
#ifdef HP_HAVE_A
    // The engine has no sink of its own: write its "stat" records (dashboard counters) once a second.
    Heartbeat heartbeat(1 * kUsPerSec, [&](TimeUs t) { sink.write(detector.stats_record(t)); });
    gateway.set_idle_hook([&](TimeUs now) { heartbeat.poll(now); });
#endif

    std::string err;
    if (!gateway.start(err)) {
        std::fprintf(stderr, "gateway could not start: %s\n", err.c_str());
        return 1;
    }
    if (!err.empty()) std::fprintf(stderr, "warning, skipped ports -> %s\n", err.c_str());

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::fprintf(stderr, "gateway running. %s\nlogging to %s  (dashboard: python3 split_c_gateway/dashboard/server.py --log %s)\n",
                 gateway.summary().c_str(), log_path.c_str(), log_path.c_str());

    const TimeUs started = clock.now();
    while (!g_stop) {
        gateway.run_once(200);
        if (seconds > 0 && clock.now() - started >= static_cast<TimeUs>(seconds) * kUsPerSec) break;
    }
    gateway.stop();
#ifdef HP_HAVE_A
    heartbeat.flush(clock.now());
#endif

    const gw::Gateway::Stats& st = gateway.stats();
    std::fprintf(stderr, "\ngateway stopped: %llu connections (%llu real, %llu decoy, %llu dropped), %llu logins captured\n",
                 static_cast<unsigned long long>(st.accepted), static_cast<unsigned long long>(st.to_real),
                 static_cast<unsigned long long>(st.to_decoy), static_cast<unsigned long long>(st.dropped),
                 static_cast<unsigned long long>(st.auth_attempts));
    return 0;
}
#endif

// --replay: Split B's PcapFileSource -> the detector -> the JSONL log (SEAMS 1-3 for a recorded trace).
// Capture timestamps are the only clock here; do not mix this with gateway mode in one engine.
static int run_replay(const char* path) {
#ifndef HP_HAVE_B
    (void)path;
    std::fprintf(stderr, "--replay needs Split B (configure with -DHP_BUILD_B=ON).\n");
    return 2;
#else
    Config cfg;
    cfg.load("config/honeypot.cfg");  // optional; defaults apply if missing

#ifdef HP_HAVE_A
    core::EngineConfig ecfg = core::EngineConfig::from_config(cfg);
    ecfg.trap_ports = cfg.get_ports("gw.trap_ports");
    for (const std::string& bad : ecfg.acl_rejected) std::fprintf(stderr, "config: ignoring bad ACL entry '%s'\n", bad.c_str());
    core::Engine engine(ecfg);
    IDetector& detector = engine;
#else
    ThresholdDetector mock(cfg.get_ports("gw.trap_ports"),
                           static_cast<std::size_t>(cfg.get_int("core.port_sweep_distinct", 10)));
    IDetector& detector = mock;
#endif

    std::unique_ptr<wire::PcapFileSource> source;
    std::string err;
    if (!wire::PcapFileSource::open(path, wire::SourceOptions::from_config(cfg), source, err)) {
        std::fprintf(stderr, "replay: %s\n", err.c_str());
        return 1;
    }
    JsonlSink sink(std::cout);
#ifdef HP_HAVE_A
    Heartbeat heartbeat(1 * kUsPerSec, [&](TimeUs t) { sink.write(engine.stats_record(t)); });
    const PipelineStats s = run_pipeline(*source, detector, sink, &heartbeat);
#else
    const PipelineStats s = run_pipeline(*source, detector, sink);
#endif
    std::fprintf(stderr, "replay: %llu events, %llu flagged decisions\n", static_cast<unsigned long long>(s.events),
                 static_cast<unsigned long long>(s.flagged));
    if (!source->error().empty()) {  // a truncated or corrupt file still replays what was readable
        std::fprintf(stderr, "replay: trace ended early: %s\n", source->error().c_str());
        return 1;
    }
    return 0;
#endif
}

int main(int argc, char** argv) {
    const char* mode = argc > 1 ? argv[1] : "--demo";
    if (std::strcmp(mode, "--demo") == 0) return run_demo();
    if (std::strcmp(mode, "--version") == 0) {
        print_version();
        return 0;
    }
    if (std::strcmp(mode, "--gateway") == 0) {
#ifdef HP_HAVE_C
        return run_gateway(argc, argv);
#else
        std::fprintf(stderr, "this build has no Split C (configure with -DHP_BUILD_C=ON)\n");
        return 2;
#endif
    }
    if (std::strcmp(mode, "--replay") == 0) {
        if (argc < 3) {
            std::fprintf(stderr, "--replay needs a trace: hp_app --replay <trace.pcap>\n");
            return 2;
        }
        return run_replay(argv[2]);
    }
    if (std::strcmp(mode, "--both") == 0) {
        std::fprintf(stderr, "%s is not wired yet: it needs the real splits (see README, seams).\n", mode);
        return 2;
    }
    print_usage();
    return std::strcmp(mode, "--help") == 0 ? 0 : 2;
}
