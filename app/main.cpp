// Integration point. Each SEAM below is the ONLY edit needed when a split lands.
#include <algorithm>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "app/pipeline.h"
#include "common/config.h"
#include "common/mocks/scripted_source.h"
#include "common/mocks/sinks.h"
#include "common/mocks/threshold_detector.h"

#ifdef HP_HAVE_A
#include "core.h"
#endif
#ifdef HP_HAVE_B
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
        "  --replay   Split B source -> detector            (not wired yet)\n"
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

// Synthetic traffic: one scanner sweeping 20 ports, one benign client.
static std::vector<Event> demo_events() {
    const Ipv4 scanner = make_ipv4(10, 0, 0, 5), benign = make_ipv4(10, 0, 0, 9), server = make_ipv4(10, 0, 0, 1);
    std::vector<Event> evs;
    for (std::uint16_t p = 1; p <= 20; ++p) evs.push_back(make_syn(p * 100000ull, scanner, server, 40000, p));
    for (int i = 0; i < 3; ++i) evs.push_back(make_conn_open(250000ull + i * 1000000ull, benign, server, 50000, 8080));
    std::stable_sort(evs.begin(), evs.end(), [](const Event& a, const Event& b) { return a.ts < b.ts; });
    return evs;
}

static int run_demo() {
    Config cfg;
    cfg.load("config/honeypot.cfg");  // optional; defaults apply if missing

    // SEAM 1 (detector): replace ThresholdDetector with hp::core::Engine once Split A lands.
    ThresholdDetector detector(cfg.get_ports("gw.trap_ports"),
                               static_cast<std::size_t>(cfg.get_int("core.port_sweep_distinct", 10)));

    // SEAM 2 (source): replace ScriptedSource with wire::PcapFileSource for --replay.
    ScriptedSource source(demo_events());

    // SEAM 3 (sink): JsonlSink is the contract's sink; the dashboard tails this output.
    JsonlSink sink(std::cout);

    const PipelineStats s = run_pipeline(source, detector, sink);
    std::fprintf(stderr, "demo: %llu events, %llu flagged decisions\n",
                 static_cast<unsigned long long>(s.events), static_cast<unsigned long long>(s.flagged));
    return s.flagged > 0 ? 0 : 1;  // smoke test: the scanner must be caught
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

    // SEAM 1 (detector): replace ThresholdDetector with hp::core::Engine once Split A lands.
    // The gateway only needs an IDetector&. The engine reads the trap ports from the app (it
    // never reads gw.* keys), so pass gcfg.trap_ports into its config here.
    ThresholdDetector detector(gcfg.trap_ports, static_cast<std::size_t>(cfg.get_int("core.port_sweep_distinct", 10)));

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
    // When the engine's Heartbeat lands: gateway.set_idle_hook([&](TimeUs now) { heartbeat.poll(now); });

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

    const gw::Gateway::Stats& st = gateway.stats();
    std::fprintf(stderr, "\ngateway stopped: %llu connections (%llu real, %llu decoy, %llu dropped), %llu logins captured\n",
                 static_cast<unsigned long long>(st.accepted), static_cast<unsigned long long>(st.to_real),
                 static_cast<unsigned long long>(st.to_decoy), static_cast<unsigned long long>(st.dropped),
                 static_cast<unsigned long long>(st.auth_attempts));
    return 0;
}
#endif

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
    if (std::strcmp(mode, "--replay") == 0 || std::strcmp(mode, "--both") == 0) {
        std::fprintf(stderr, "%s is not wired yet: it needs the real splits (see README, seams).\n", mode);
        return 2;
    }
    print_usage();
    return std::strcmp(mode, "--help") == 0 ? 0 : 2;
}
