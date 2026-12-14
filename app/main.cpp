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
#include "app/explain.h"
#include "core.h"
#include "engine/engine.h"
#include "engine/top_report.h"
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
        "usage: hp_app <mode> [options]\n"
        "modes\n"
        "  --demo                 synthetic scan + benign traffic through the pipeline (default)\n"
        "  --replay <trace.pcap>  Split B pcap source -> detector -> JSONL log\n"
        "  --gateway              Split C gateway with the detector (Ctrl+C stops it)\n"
        "  --both <trace.pcap>    replay the trace into the log, then run the gateway; each has its\n"
        "                         own engine, because capture time and wall-clock time must not mix\n"
        "  --version              linked splits and their versions\n"
        "options (every mode)\n"
        "  --config <file>        config file (default config/honeypot.cfg)\n"
        "  --set key=value        override one config key, e.g. --set wire.syn_hint_mode=resolved\n"
        "  --log <file>           JSONL log (default: stdout; gateway: data/gateway.jsonl, appended)\n"
        "  --explain              also log what every rule saw on every event (config/explain/ds\n"
        "                         records, read by the presenter console in app/console)\n"
        "  --seconds <n>          gateway only: stop after n seconds\n");
}

static void print_version() {
    std::puts("hp_app (integration); linked splits:");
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
    std::puts("  seam: HP_OWN_DS=ON (B's flow tracker and C's NAT table run on hp::core structures)");
#else
    std::puts("  seam: HP_OWN_DS=OFF (B and C use std containers)");
#endif
}

// ---- options shared by every mode -------------------------------------------------------------

struct Options {
    std::string mode;
    std::string trace;                       // --replay / --both
    std::string config = "config/honeypot.cfg";
    std::vector<std::string> sets;           // --set key=value, applied after the file
    std::string log;                         // empty: stdout (demo, replay) or the gateway default
    bool explain = false;
    long seconds = 0;
};

static bool parse_options(int argc, char** argv, Options& o) {
    o.mode = argc > 1 ? argv[1] : "--demo";
    int i = 2;
    if ((o.mode == "--replay" || o.mode == "--both") && i < argc && argv[i][0] != '-') o.trace = argv[i++];
    for (; i < argc; ++i) {
        const bool has_value = i + 1 < argc;
        if (std::strcmp(argv[i], "--config") == 0 && has_value) {
            o.config = argv[++i];
        } else if (std::strcmp(argv[i], "--set") == 0 && has_value) {
            const std::string kv = argv[++i];
            if (kv.find('=') == std::string::npos) {
                std::fprintf(stderr, "--set needs key=value, got '%s'\n", kv.c_str());
                return false;
            }
            o.sets.push_back(kv);
        } else if (std::strcmp(argv[i], "--log") == 0 && has_value) {
            o.log = argv[++i];
        } else if (std::strcmp(argv[i], "--seconds") == 0 && has_value) {
            o.seconds = std::atol(argv[++i]);
        } else if (std::strcmp(argv[i], "--explain") == 0) {
            o.explain = true;
        } else {
            std::fprintf(stderr, "unknown or incomplete option: %s\n", argv[i]);
            return false;
        }
    }
    return true;
}

static void load_config(const Options& o, Config& cfg, bool quiet_if_missing) {
    if (!cfg.load(o.config) && !quiet_if_missing)
        std::fprintf(stderr, "note: %s not found, using defaults\n", o.config.c_str());
    for (const std::string& kv : o.sets) cfg.parse(kv + "\n");  // same syntax as a config line
}

#ifdef HP_HAVE_A
// The engine reads only core.* keys, so the app injects the trap ports that live under gw.*.
static core::EngineConfig engine_config(const Config& cfg) {
    core::EngineConfig ecfg = core::EngineConfig::from_config(cfg);
    ecfg.trap_ports = cfg.get_ports("gw.trap_ports");
    for (const std::string& bad : ecfg.acl_rejected)  // bad CIDR entries are skipped, never fatal
        std::fprintf(stderr, "config: ignoring bad ACL entry '%s'\n", bad.c_str());
    return ecfg;
}
#endif

// ---- offline runs: demo and replay (event timestamps are the only clock) ------------------------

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

struct OfflineResult {
    PipelineStats stats;
    Action scanner_worst = Action::ALLOW;  // strictest action for the demo's two sources
    Action benign_worst = Action::ALLOW;
};

// source -> detector -> sink, with a fresh engine. `mode` only labels the config record.
static OfflineResult run_offline(IEventSource& source, const Config& cfg, const Options& o, ILogSink& sink,
                                 const char* mode) {
    // SEAM 1 (detector): Split A's engine when linked, the mock otherwise.
#ifdef HP_HAVE_A
    core::Engine engine(engine_config(cfg));
    app::ExplainingDetector<core::Engine> explaining(engine, sink);
    IDetector& inner = o.explain ? static_cast<IDetector&>(explaining) : static_cast<IDetector&>(engine);
    if (o.explain) sink.write(app::config_record(0, engine.config(), cfg, mode));
#else
    (void)mode;
    (void)o;
    ThresholdDetector mock(cfg.get_ports("gw.trap_ports"),
                           static_cast<std::size_t>(cfg.get_int("core.port_sweep_distinct", 10)));
    IDetector& inner = mock;
#endif
    RecordingDetector recorder(inner);

    // The engine has no sink of its own, so the app writes its "stat" records (the dashboard
    // counters read them): one per second of event time, plus a final one at the end.
    OfflineResult r;
#ifdef HP_HAVE_A
    const std::size_t top_n = core::top_n_from_config(cfg);  // core.top_n, 0 = off
    Heartbeat heartbeat(1 * kUsPerSec, [&](TimeUs t) {
        sink.write(engine.stats_record(t));
        core::write_top(engine, sink, t, top_n);
        if (o.explain) sink.write(app::ds_record(engine, t));
    });
    r.stats = run_pipeline(source, recorder, sink, &heartbeat);
#else
    r.stats = run_pipeline(source, recorder, sink);
#endif
    r.scanner_worst = recorder.worst(scanner_ip());
    r.benign_worst = recorder.worst(benign_ip());
    return r;
}

// stdout, or a file (truncated: an offline run is one complete log).
struct LogTarget {
    std::ofstream file;
    std::ostream* out = &std::cout;
    bool open(const std::string& path, bool append) {
        if (path.empty()) return true;
        file.open(path, append ? std::ios::app : std::ios::trunc);
        if (!file) {
            std::fprintf(stderr, "cannot open log file %s (does its folder exist?)\n", path.c_str());
            return false;
        }
        file << std::unitbuf;  // flush per record so a dashboard tailing the file sees it at once
        out = &file;
        return true;
    }
};

static int run_demo(const Options& o) {
    Config cfg;
    load_config(o, cfg, /*quiet_if_missing=*/true);
    LogTarget log;
    if (!log.open(o.log, false)) return 1;
    // SEAM 2 (source): ScriptedSource here; --replay uses wire::PcapFileSource.
    ScriptedSource source(demo_events());
    // SEAM 3 (sink): JsonlSink is the contract's sink; the dashboard tails this output.
    JsonlSink sink(*log.out);
    const OfflineResult r = run_offline(source, cfg, o, sink, "demo");
    std::fprintf(stderr, "demo: %llu events, %llu flagged decisions\n",
                 static_cast<unsigned long long>(r.stats.events), static_cast<unsigned long long>(r.stats.flagged));

    // Smoke test with teeth: the scanner must end at the decoy, the benign client must never be flagged.
    const bool ok = r.scanner_worst >= Action::REDIRECT && r.benign_worst == Action::ALLOW;
    if (!ok)
        std::fprintf(stderr, "demo FAILED: scanner strictest action %d (want >= REDIRECT), benign %d (want ALLOW)\n",
                     static_cast<int>(r.scanner_worst), static_cast<int>(r.benign_worst));
    return ok ? 0 : 1;
}

// --replay: Split B's PcapFileSource -> the detector -> the JSONL log.
static int replay_into(const Options& o, const Config& cfg, ILogSink& sink) {
#ifndef HP_HAVE_B
    (void)o;
    (void)cfg;
    (void)sink;
    std::fprintf(stderr, "--replay needs Split B (configure with -DHP_BUILD_B=ON).\n");
    return 2;
#else
    std::unique_ptr<wire::PcapFileSource> source;
    std::string err;
    if (!wire::PcapFileSource::open(o.trace, wire::SourceOptions::from_config(cfg), source, err)) {
        std::fprintf(stderr, "replay: %s\n", err.c_str());
        return 1;
    }
    const OfflineResult r = run_offline(*source, cfg, o, sink, "replay");
    std::fprintf(stderr, "replay: %llu events, %llu flagged decisions (SYN mode %s)\n",
                 static_cast<unsigned long long>(r.stats.events), static_cast<unsigned long long>(r.stats.flagged),
                 cfg.get("wire.syn_hint_mode", "immediate").c_str());
    if (!source->error().empty()) {  // a truncated or corrupt file still replays what was readable
        std::fprintf(stderr, "replay: trace ended early: %s\n", source->error().c_str());
        return 1;
    }
    return 0;
#endif
}

static int run_replay(const Options& o) {
    if (o.trace.empty()) {
        std::fprintf(stderr, "--replay needs a trace: hp_app --replay <trace.pcap>\n");
        return 2;
    }
    Config cfg;
    load_config(o, cfg, /*quiet_if_missing=*/true);
    LogTarget log;
    if (!log.open(o.log, false)) return 1;
    JsonlSink sink(*log.out);
    return replay_into(o, cfg, sink);
}

#ifdef HP_HAVE_C
// ---- gateway mode (Split C) ------------------------------------------------------------------
// Ctrl+C sets this flag; the loop below checks it. (A signal handler can only reach a global.)
static volatile std::sig_atomic_t g_stop = 0;
static void on_signal(int) { g_stop = 1; }

// --gateway, and the second half of --both (`replay_first`).
static int run_gateway(const Options& o, bool replay_first) {
    if (replay_first && o.trace.empty()) {  // checked before anything is opened or created
        std::fprintf(stderr, "--both needs a trace: hp_app --both <trace.pcap> [gateway options]\n");
        return 2;
    }
    Config cfg;
    load_config(o, cfg, /*quiet_if_missing=*/false);
    const gw::GatewayConfig gcfg = gw::GatewayConfig::from_config(cfg);

    LogTarget log;
    if (!log.open(o.log.empty() ? std::string("data/gateway.jsonl") : o.log, /*append=*/true)) return 1;
    // SEAM 3 (sink): JsonlSink as always.
    JsonlSink sink(*log.out);

    if (replay_first) {
        // A separate engine for the trace: its capture timestamps must never meet the gateway's
        // wall-clock ones inside one engine (contract doc, open item 2).
        const int rc = replay_into(o, cfg, sink);
        if (rc != 0) return rc;
    }

    // SEAM 1 (detector): Split A's engine when linked, the mock otherwise.
#ifdef HP_HAVE_A
    core::EngineConfig ecfg = engine_config(cfg);
    ecfg.trap_ports = gcfg.trap_ports;
    core::Engine engine(ecfg);
    app::ExplainingDetector<core::Engine> explaining(engine, sink);
    IDetector& detector = o.explain ? static_cast<IDetector&>(explaining) : static_cast<IDetector&>(engine);
#else
    ThresholdDetector detector(gcfg.trap_ports, static_cast<std::size_t>(cfg.get_int("core.port_sweep_distinct", 10)));
#endif

    gw::SystemClock clock;
    gw::Gateway gateway(gcfg, detector, sink, clock);
#ifdef HP_HAVE_A
    if (o.explain) sink.write(app::config_record(clock.now(), engine.config(), cfg, "gateway"));
    // The engine has no sink of its own: write its "stat" records (dashboard counters) once a second.
    const std::size_t top_n = core::top_n_from_config(cfg);  // core.top_n, 0 = off
    Heartbeat heartbeat(1 * kUsPerSec, [&](TimeUs t) {
        sink.write(engine.stats_record(t));
        core::write_top(engine, sink, t, top_n);
        if (o.explain) sink.write(app::ds_record(engine, t));
    });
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
    const std::string log_path = o.log.empty() ? std::string("data/gateway.jsonl") : o.log;
    std::fprintf(stderr, "gateway running. %s\nlogging to %s  (dashboard: python3 split_c_gateway/dashboard/server.py --log %s)\n",
                 gateway.summary().c_str(), log_path.c_str(), log_path.c_str());

    const TimeUs started = clock.now();
    while (!g_stop) {
        gateway.run_once(200);
        if (o.seconds > 0 && clock.now() - started >= static_cast<TimeUs>(o.seconds) * kUsPerSec) break;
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

int main(int argc, char** argv) {
    Options o;
    if (argc > 1 && (std::strcmp(argv[1], "--help") == 0 || std::strcmp(argv[1], "-h") == 0)) {
        print_usage();
        return 0;
    }
    if (!parse_options(argc, argv, o)) return 2;
    if (o.mode == "--demo") return run_demo(o);
    if (o.mode == "--version") {
        print_version();
        return 0;
    }
    if (o.mode == "--replay") return run_replay(o);
    if (o.mode == "--gateway" || o.mode == "--both") {
#ifdef HP_HAVE_C
        return run_gateway(o, o.mode == "--both");
#else
        std::fprintf(stderr, "this build has no Split C (configure with -DHP_BUILD_C=ON)\n");
        return 2;
#endif
    }
    print_usage();
    return 2;
}
