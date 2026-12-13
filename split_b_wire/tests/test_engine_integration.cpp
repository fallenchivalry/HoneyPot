// Runs the generated traces through the REAL Split A engine (built only when hp_core exists) and
// checks them the way the Split A contract doc says the evaluator will: attacks reach REDIRECT or
// stricter inside [start_us, end_us + slack]; benign sources stay ALLOW.
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "common/config.h"
#include "common/hp_test.h"
#include "core.h"
#include "engine/engine.h"
#include "pcap/pcap_source.h"
#include "tracegen/tracegen.h"

using namespace hp;
using namespace hp::wire;

namespace {

struct Flag {
    TimeUs ts;
    Action action;
    Reason reason;
    EventKind kind;
};
using FlagMap = std::map<std::uint32_t, std::vector<Flag>>;

FlagMap run_engine(const Trace& tr, bool resolved) {
    std::ostringstream os;
    write_pcap(tr, os);
    PcapReader reader;
    reader.open_stream(std::make_unique<std::istringstream>(os.str()));
    SourceOptions o;
    o.tracker.syn_resolved = resolved;
    PcapFileSource src(std::move(reader), o);

    Config cfg;
    cfg.parse("gw.trap_ports = 2222, 2323, 3306, 5432, 8000, 8001\n");  // the shipped defaults
    core::EngineConfig ecfg = core::EngineConfig::from_config(cfg);
    ecfg.trap_ports = cfg.get_ports("gw.trap_ports");
    core::Engine engine(ecfg);

    FlagMap flags;
    Event e;
    TimeUs last = 0;
    while (src.next(e)) {
        last = e.ts;
        const Decision d = engine.on_event(e);
        if (d.action != Action::ALLOW) flags[e.src.v].push_back({e.ts, d.action, d.reason, e.kind});
    }
    engine.tick(last);
    return flags;
}

Action max_in(const FlagMap& f, std::uint32_t src, TimeUs from, TimeUs to, TimeUs* first_redirect = nullptr) {
    Action best = Action::ALLOW;
    auto it = f.find(src);
    if (it == f.end()) return best;
    bool seen = false;
    for (const Flag& x : it->second) {
        if (x.ts < from || x.ts > to) continue;
        if (x.action > best) best = x.action;
        if (!seen && x.action >= Action::REDIRECT) {
            seen = true;
            if (first_redirect) *first_redirect = x.ts;
        }
    }
    return best;
}

const TimeUs kSlack = 35 * kUsPerSec;  // covers the half-open timeout in resolved mode

}  // namespace

HP_TEST(engine_catches_every_mvp_attack_and_leaves_benign_alone) {
    const Trace tr = make_mvp_trace(1);
    for (bool resolved : {false, true}) {
        const FlagMap f = run_engine(tr, resolved);
        for (const TruthRow& r : tr.truth) {
            const Action a = max_in(f, r.src.v, r.start, r.end + kSlack);
            if (r.is_attack()) HP_CHECK(a >= Action::REDIRECT);
            else HP_CHECK(a == Action::ALLOW);
        }
        HP_CHECK(f.find(make_ipv4(10, 0, 0, 1).v) == f.end());  // the server is never flagged
    }
}

HP_TEST(engine_on_the_compare_trace_immediate_versus_resolved) {
    const Trace tr = make_compare_trace(1);
    const FlagMap imm = run_engine(tr, false), res = run_engine(tr, true);
    for (const TruthRow& r : tr.truth) {
        const Action a = max_in(imm, r.src.v, r.start, r.end + kSlack);
        const Action b = max_in(res, r.src.v, r.start, r.end + kSlack);
        if (r.is_attack()) {
            HP_CHECK(a >= Action::REDIRECT);
            HP_CHECK(b >= Action::REDIRECT);
        } else if (r.cls == "benign_multiport") {
            HP_CHECK(a == Action::WATCH);  // immediate mode: 12 completed connections read as a sweep
            HP_CHECK(b == Action::ALLOW);  // resolved mode: nothing failed, nothing reported
        } else {
            HP_CHECK(a == Action::ALLOW);
            HP_CHECK(b == Action::ALLOW);
        }
        if (r.src == make_ipv4(10, 0, 0, 68)) {  // the silently filtered sweep
            TimeUs ta = 0, tb = 0;
            max_in(imm, r.src.v, r.start, r.end + kSlack, &ta);
            max_in(res, r.src.v, r.start, r.end + kSlack, &tb);
            HP_CHECK(ta - r.start < 5 * kUsPerSec);
            HP_CHECK(tb - r.start >= 30 * kUsPerSec);  // resolved waits out the half-open timeout
        }
    }
}

HP_TEST(a_scan_must_touch_twenty_ports_to_reach_redirect) {
    // Documents why kScanPorts is 20: the engine fires its sweep rule at 10 distinct ports and again
    // at 20, and only the second fire reaches REDIRECT.
    auto worst_for = [](int ports) {
        TraceBuilder b(3);
        b.add_connect_scan(make_ipv4(10, 0, 0, 67), make_ipv4(10, 0, 0, 1), kTraceEpochUs + 40 * kUsPerSec, ports, 20, 200000);
        const Trace tr = b.finish();
        return max_in(run_engine(tr, false), make_ipv4(10, 0, 0, 67).v, 0, ~0ull);
    };
    HP_CHECK(worst_for(15) == Action::WATCH);
    HP_CHECK(worst_for(kScanPorts) >= Action::REDIRECT);
}

// The wire side of the Split A contract doc's golden scenario 3, end to end: SYNs to ports 1..20,
// 100 ms apart, written to a pcap, parsed, tracked and decided by the real engine.
HP_TEST(golden_scenario_3_through_pcap_and_engine) {
    TraceBuilder b(11);
    const Ipv4 atk = make_ipv4(10, 0, 0, 66);
    b.add_syn_sweep(atk, make_ipv4(10, 0, 0, 1), kTraceEpochUs + 40 * kUsPerSec, 20, 1, 100000);
    const Trace tr = b.finish();

    std::ostringstream os;
    write_pcap(tr, os);
    PcapReader reader;
    reader.open_stream(std::make_unique<std::istringstream>(os.str()));
    PcapFileSource src(std::move(reader), SourceOptions{});
    core::EngineConfig ecfg;
    ecfg.trap_ports = {2222, 2323, 3306, 5432, 8000, 8001};
    core::Engine engine(ecfg);

    std::vector<Decision> probes;  // the decision on each of the attacker's 20 probes
    Event e;
    while (src.next(e)) {
        const Decision d = engine.on_event(e);
        if (e.src == atk && e.hint == ScanHint::SYN_ONLY) probes.push_back(d);
    }
    HP_CHECK_EQ(probes.size(), 20u);
    for (int i = 0; i < 9; ++i) HP_CHECK(probes[i].action == Action::ALLOW);  // ports 1..9
    HP_CHECK(probes[9].action == Action::WATCH);                              // port 10
    HP_CHECK(probes[9].reason == Reason::PORT_SWEEP);
    HP_CHECK_EQ(probes[9].score, 40);
    for (int i = 10; i < 19; ++i) {                                           // ports 11..19
        HP_CHECK(probes[i].action == Action::WATCH);
        HP_CHECK_EQ(probes[i].score, 39);
    }
    HP_CHECK(probes[19].action == Action::REDIRECT);                          // port 20
    HP_CHECK(probes[19].reason == Reason::PORT_SWEEP);
    HP_CHECK_EQ(probes[19].score, 79);
}

// A SYN flood from one fixed source port: every SYN is the same 4-tuple. Immediate mode must count
// each SYN (Split A contract); resolved mode reports one event per failed flow, so it cannot see this
// flood. That is the price of resolved mode's lower false-positive rate, recorded here on purpose.
HP_TEST(fixed_port_syn_flood_caught_in_immediate_mode_only) {
    Trace tr;
    const Ipv4 a = make_ipv4(10, 0, 0, 74), s = make_ipv4(10, 0, 0, 1);
    TimeUs ts = kTraceEpochUs + 40 * kUsPerSec;
    for (int i = 0; i < kBurstSyns; ++i, ts += 30000)
        tr.packets.push_back({ts, build_tcp_packet(a, s, 40000, 9, tcpflag::SYN, 1000u + static_cast<std::uint32_t>(i), 0)});
    const TimeUs t0 = tr.packets.front().ts, t1 = tr.packets.back().ts;
    HP_CHECK(max_in(run_engine(tr, false), a.v, t0, t1 + kSlack) >= Action::REDIRECT);
    HP_CHECK(max_in(run_engine(tr, true), a.v, t0, t1 + kSlack) == Action::ALLOW);
}

HP_TEST(ftp_bruteforce_reaches_redirect_and_a_typo_does_not) {
    TraceBuilder b(5);
    const Ipv4 atk = make_ipv4(10, 0, 0, 75), user = make_ipv4(10, 0, 1, 20), srv = make_ipv4(10, 0, 0, 1);
    const TimeUs t0 = kTraceEpochUs + 40 * kUsPerSec;
    b.add_ftp_bruteforce(atk, srv, t0, kBruteAttempts, 1500000);
    b.add_ftp_login(user, srv, t0 + 2 * kUsPerSec, 2);  // two typos, then success: below the threshold
    const Trace tr = b.finish();
    for (bool resolved : {false, true}) {
        const FlagMap f = run_engine(tr, resolved);
        auto it = f.find(atk.v);
        HP_CHECK(it != f.end());
        if (it == f.end()) continue;
        const Flag& first = it->second.front();  // the 5th failed login, nothing earlier
        HP_CHECK(first.action == Action::REDIRECT);
        HP_CHECK(first.reason == Reason::BRUTE_FORCE);
        HP_CHECK(first.kind == EventKind::AUTH_ATTEMPT);
        HP_CHECK(f.find(user.v) == f.end());
        HP_CHECK(f.find(srv.v) == f.end());
    }
}

HP_TEST_MAIN()
