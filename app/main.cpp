// Integration point. Each SEAM below is the ONLY edit needed when a split lands.
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iostream>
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
        "  --gateway  Split C gateway with the detector     (not wired yet)\n"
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

int main(int argc, char** argv) {
    const char* mode = argc > 1 ? argv[1] : "--demo";
    if (std::strcmp(mode, "--demo") == 0) return run_demo();
    if (std::strcmp(mode, "--version") == 0) {
        print_version();
        return 0;
    }
    if (std::strcmp(mode, "--replay") == 0 || std::strcmp(mode, "--gateway") == 0 ||
        std::strcmp(mode, "--both") == 0) {
        std::fprintf(stderr, "%s is not wired yet: it needs the real splits (see README, seams).\n", mode);
        return 2;
    }
    print_usage();
    return std::strcmp(mode, "--help") == 0 ? 0 : 2;
}
