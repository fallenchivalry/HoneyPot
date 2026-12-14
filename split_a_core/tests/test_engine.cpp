// Scenario tests for the detection engine. Events are replayed through
// hp::ScriptedSource; time only ever comes from Event::ts and SimClock.
#include <cstdint>
#include <cstdio>
#include <map>
#include <algorithm>
#include <iterator>
#include <random>
#include <string>
#include <vector>

#include "common/config.h"
#include "common/hp_test.h"
#include "common/mocks/scripted_source.h"
#include "common/mocks/sim_clock.h"
#include "engine/engine.h"

using namespace hp;
using hp::core::BasicEngine;
using hp::core::Engine;
using hp::core::EngineConfig;
using hp::core::HashMode;
using hp::core::EvalTrace;
using hp::core::AclEntry;

namespace {

constexpr TimeUs S = kUsPerSec;
const Ipv4 kScanner = make_ipv4(10, 0, 0, 5);
const Ipv4 kBenign = make_ipv4(10, 0, 0, 9);
const Ipv4 kServer = make_ipv4(10, 0, 0, 1);

EngineConfig test_cfg() {
    EngineConfig c;  // defaults == config/honeypot.cfg
    c.trap_ports = {2222, 3306};
    return c;
}

Event mk_event(TimeUs ts, Ipv4 src, std::uint16_t dport, EventKind kind = EventKind::CONN_OPEN,
               ScanHint hint = ScanHint::NONE) {
    Event e;
    e.ts = ts;
    e.kind = kind;
    e.proto = Proto::TCP;
    e.src = src;
    e.dst = kServer;
    e.sport = 40000;
    e.dport = dport;
    e.hint = hint;
    return e;
}

// A failed login at a decoy (Split C emits these; the source is normally already redirected).
Event mk_auth(TimeUs ts, Ipv4 src, std::uint16_t dport = 2121) {
    return mk_event(ts, src, dport, EventKind::AUTH_ATTEMPT);
}

template <typename Eng>
std::vector<Decision> run_events(Eng& eng, const std::vector<Event>& evs) {
    ScriptedSource src(evs);
    std::vector<Decision> out;
    Event e;
    while (src.next(e)) out.push_back(eng.on_event(e));
    return out;
}

bool same(const Decision& a, const Decision& b) {
    return a.src == b.src && a.action == b.action && a.reason == b.reason && a.score == b.score &&
           a.expires == b.expires;
}

}  // namespace

HP_TEST(trap_hit_redirects_then_sticks_then_decays_to_watch) {
    Engine eng(test_cfg());
    auto d = run_events(eng, {mk_event(1 * S, kScanner, 2222), mk_event(2 * S, kScanner, 8080),
                              mk_event(62 * S, kScanner, 8080)});
    HP_CHECK(d[0].action == Action::REDIRECT);
    HP_CHECK(d[0].reason == Reason::TRAP_HIT);
    HP_CHECK_EQ(d[0].score, 60);
    HP_CHECK_EQ(d[0].expires, 61 * S);
    // Sticky during the ban: same decision, even for an innocent port.
    HP_CHECK(d[1].action == Action::REDIRECT);
    HP_CHECK_EQ(d[1].expires, 61 * S);
    // Ban over, no new offense: not re-banned, only WATCHed while the score decays.
    HP_CHECK(d[2].action == Action::WATCH);
    HP_CHECK(d[2].reason == Reason::TRAP_HIT);
    HP_CHECK_EQ(d[2].score, 59);
    HP_CHECK_EQ(d[2].expires, 0u);
}

HP_TEST(benign_client_is_never_flagged) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (int i = 0; i < 1000; ++i) evs.push_back(mk_event(i * S / 10, kBenign, 8080));
    // A few more ports, still well under the sweep threshold.
    for (std::uint16_t p = 9000; p < 9005; ++p) evs.push_back(mk_event(101 * S + p, kBenign, p));
    for (const Decision& d : run_events(eng, evs)) {
        HP_CHECK(d.action == Action::ALLOW);
        HP_CHECK(d.reason == Reason::NONE);
    }
}

HP_TEST(fast_port_sweep_watch_then_redirect) {
    Engine eng(test_cfg());
    std::vector<Event> evs;  // same shape as the app's demo scanner: 20 ports, 100 ms apart
    for (std::uint16_t p = 1; p <= 20; ++p)
        evs.push_back(make_syn(p * 100000ull, kScanner, kServer, 40000, p));
    auto d = run_events(eng, evs);
    for (int i = 0; i < 9; ++i) HP_CHECK(d[i].action == Action::ALLOW);  // ports 1..9
    for (int i = 9; i < 19; ++i) {                                         // 10th distinct port fires
        HP_CHECK(d[i].action == Action::WATCH);
        HP_CHECK(d[i].reason == Reason::PORT_SWEEP);
    }
    HP_CHECK(d[19].action == Action::REDIRECT);  // a second sweep's worth: score ~80
    HP_CHECK(d[19].reason == Reason::PORT_SWEEP);
    HP_CHECK(d[19].score >= 79 && d[19].score <= 80);
    HP_CHECK_EQ(d[19].expires, 2 * S + 60 * S);
}

HP_TEST(slow_scan_is_caught_by_the_long_window) {
    Engine eng(test_cfg());
    std::vector<Event> evs;  // one new port every 2 s: never more than 5 distinct per 10 s window
    for (int i = 0; i < 30; ++i)
        evs.push_back(mk_event(i * 2 * S, kScanner, static_cast<std::uint16_t>(1000 + i)));
    auto d = run_events(eng, evs);
    for (int i = 0; i < 14; ++i) HP_CHECK(d[i].action == Action::ALLOW);  // ports 1..14
    HP_CHECK(d[14].action == Action::REDIRECT);                           // the 15th distinct port, t = 28 s
    HP_CHECK(d[14].reason == Reason::PORT_SWEEP);
    HP_CHECK_EQ(d[14].expires, 28 * S + 60 * S);
    HP_CHECK_EQ(eng.stats().slow_sweep_hits, 1u);
    for (int i = 15; i < 30; ++i) HP_CHECK(d[i].action == Action::REDIRECT);
}

HP_TEST(slow_sweep_trace_says_which_window_fired) {
    Engine eng(test_cfg());
    for (int i = 0; i < 14; ++i) {
        eng.on_event(mk_event(i * 2 * S, kScanner, static_cast<std::uint16_t>(1000 + i)));
        HP_CHECK(!eng.last_eval().slow_fired);
        HP_CHECK_EQ(eng.last_eval().slow_ports_in_window, i + 1);
    }
    eng.on_event(mk_event(28 * S, kScanner, 1014));
    HP_CHECK(eng.last_eval().slow_fired);
    HP_CHECK(eng.last_eval().fired_rule(Reason::PORT_SWEEP));
    // A fast sweep is not reported as a slow one.
    Engine fast(test_cfg());
    for (int i = 0; i < 10; ++i) fast.on_event(mk_event(i * S / 10, kScanner, static_cast<std::uint16_t>(2000 + i)));
    HP_CHECK(fast.last_eval().fired_rule(Reason::PORT_SWEEP));
    HP_CHECK(!fast.last_eval().slow_fired);
    HP_CHECK_EQ(fast.stats().slow_sweep_hits, 0u);
}

HP_TEST(slow_sweep_window_slides_and_repeat_ports_do_not_count) {
    Engine eng(test_cfg());  // 15 distinct ports in 300 s
    std::vector<Event> evs;  // one new port every 25 s: only 12 fit in any 300 s window
    for (int i = 0; i < 40; ++i)
        evs.push_back(mk_event(i * 25 * S, kScanner, static_cast<std::uint16_t>(1000 + i)));
    for (const Decision& d : run_events(eng, evs)) HP_CHECK(d.action == Action::ALLOW);

    Engine again(test_cfg());  // the same 3 ports over and over is a client, not a sweep
    std::vector<Event> rep;
    for (int i = 0; i < 90; ++i) rep.push_back(mk_event(i * 3 * S, kScanner, static_cast<std::uint16_t>(80 + i % 3)));
    for (const Decision& d : run_events(again, rep)) HP_CHECK(d.action == Action::ALLOW);
}

HP_TEST(very_slow_scan_still_evades_known_limit) {
    // The honest remaining limit: slower than 15 ports per 300 s (one port every 20 s or more)
    // is below any finite window. Raise core.slow_sweep_window_s to move the line.
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (int i = 0; i < 30; ++i)
        evs.push_back(mk_event(i * 30 * S, kScanner, static_cast<std::uint16_t>(1000 + i)));
    for (const Decision& d : run_events(eng, evs)) HP_CHECK(d.action == Action::ALLOW);

    EngineConfig wide = test_cfg();
    wide.slow_sweep_window_us = 900 * S;  // a longer window catches it; memory stays bounded by the threshold
    Engine w(wide);
    auto d = run_events(w, evs);
    HP_CHECK(d[14].action == Action::REDIRECT);
}

HP_TEST(slow_sweep_can_be_turned_off_and_is_read_from_config) {
    EngineConfig off = test_cfg();
    off.slow_sweep_distinct = 0;
    Engine eng(off);
    std::vector<Event> evs;
    for (int i = 0; i < 30; ++i)
        evs.push_back(mk_event(i * 2 * S, kScanner, static_cast<std::uint16_t>(1000 + i)));
    for (const Decision& d : run_events(eng, evs)) HP_CHECK(d.action == Action::ALLOW);

    Config c;
    c.parse("core.slow_sweep_distinct = 20\ncore.slow_sweep_window_s = 120\ncore.points_slow_sweep = 30\n");
    EngineConfig e = EngineConfig::from_config(c);
    HP_CHECK_EQ(e.slow_sweep_distinct, 20u);
    HP_CHECK_EQ(e.slow_sweep_window_us, 120 * S);
    HP_CHECK_EQ(e.points_slow_sweep, 30.0);
    HP_CHECK_EQ(EngineConfig::from_config(Config()).slow_sweep_distinct, 15u);  // defaults
}

HP_TEST(slow_sweep_is_one_offence_when_the_fast_rule_fires_too) {
    Engine eng(test_cfg());  // a quick sweep also fills the slow list; it must not fire twice
    std::vector<Event> evs;
    for (int i = 0; i < 40; ++i)
        evs.push_back(mk_event(i * S / 10, kScanner, static_cast<std::uint16_t>(1000 + i)));
    auto d = run_events(eng, evs);
    HP_CHECK(d[9].action == Action::WATCH);  // 10th port: one sweep's worth of points (40)
    HP_CHECK_EQ(eng.stats().slow_sweep_hits, 0u);
}

HP_TEST(syn_burst_fires_on_the_51st_syn) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (int i = 0; i < 110; ++i) evs.push_back(make_syn(i * 1000ull, kScanner, kServer, 40000, 80));
    auto d = run_events(eng, evs);
    for (int i = 0; i < 50; ++i) HP_CHECK(d[i].action == Action::ALLOW);  // 50 is not "more than 50"
    HP_CHECK(d[50].action == Action::WATCH);
    HP_CHECK(d[50].reason == Reason::SYN_RATE);
    HP_CHECK(d[101].action == Action::REDIRECT);  // window cleared at 51; next 51 fire again
    HP_CHECK(d[101].reason == Reason::SYN_RATE);
    for (int i = 102; i < 110; ++i) {
        HP_CHECK(d[i].action == Action::REDIRECT);  // sticky
        HP_CHECK_EQ(d[i].expires, d[101].expires);
    }
}

HP_TEST(first_offense_never_jumps_to_block) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (std::uint16_t p = 1; p <= 10; ++p) evs.push_back(mk_event(p * S / 10, kScanner, p));  // sweep: ~40
    evs.push_back(mk_event(11 * S / 10, kScanner, 2222));  // trap: ~100 >= block, but no strike yet
    auto d = run_events(eng, evs);
    HP_CHECK(d[9].action == Action::WATCH);
    HP_CHECK(d[10].action == Action::REDIRECT);
    HP_CHECK(d[10].reason == Reason::TRAP_HIT);
}

HP_TEST(repeat_offender_escalates_to_block) {
    Engine eng(test_cfg());
    auto d = run_events(eng, {mk_event(0, kScanner, 2222), mk_event(70 * S, kScanner, 3306),
                              mk_event(100 * S, kScanner, 8080)});
    HP_CHECK(d[0].action == Action::REDIRECT);
    HP_CHECK(d[1].action == Action::BLOCK);  // score 55 left + 60 >= 90, one strike on record
    HP_CHECK(d[1].reason == Reason::TRAP_HIT);
    HP_CHECK_EQ(d[1].score, 115);
    HP_CHECK_EQ(d[1].expires, 70 * S + 600 * S);
    HP_CHECK(d[2].action == Action::BLOCK);  // sticky
    HP_CHECK_EQ(d[2].expires, d[1].expires);
}

HP_TEST(score_decay_grants_amnesty) {
    EngineConfig c = test_cfg();
    c.idle_us = 1000000 * S;  // keep the source in the table so decay, not eviction, resets it
    Engine eng(c);
    auto d = run_events(eng, {mk_event(0, kScanner, 2222), mk_event(1000 * S, kScanner, 2222)});
    HP_CHECK(d[0].action == Action::REDIRECT);
    HP_CHECK(d[1].action == Action::REDIRECT);  // score decayed to 0 and strikes reset: not BLOCK
    HP_CHECK_EQ(d[1].score, 60);
}

HP_TEST(replies_and_decoy_events_do_not_count_as_a_sweep) {
    EngineConfig c = test_cfg();
    c.bruteforce_attempts = 1000;  // this test is about the sweep rule; brute force has its own tests
    Engine eng(c);
    std::vector<Event> evs;
    for (int i = 0; i < 50; ++i)  // a busy server's replies: many distinct dports, hint NONE
        evs.push_back(mk_event(i * 1000ull, kServer, static_cast<std::uint16_t>(40000 + i),
                               EventKind::PACKET, ScanHint::NONE));
    for (int i = 0; i < 20; ++i)  // decoy-side events carry ports but are not probes
        evs.push_back(mk_event(100000 + i * 1000ull, kBenign, static_cast<std::uint16_t>(9000 + i),
                               EventKind::AUTH_ATTEMPT));
    Event icmp = mk_event(200000, kBenign, 0, EventKind::PACKET, ScanHint::ICMP_SWEEP);
    icmp.proto = Proto::ICMP;
    evs.push_back(icmp);
    for (const Decision& d : run_events(eng, evs)) HP_CHECK(d.action == Action::ALLOW);
}

HP_TEST(sources_are_independent) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (std::uint16_t p = 1; p <= 20; ++p) {
        evs.push_back(make_syn(p * 100000ull, kScanner, kServer, 40000, p));
        evs.push_back(mk_event(p * 100000ull + 1, kBenign, 8080));
    }
    auto d = run_events(eng, evs);
    for (std::size_t i = 0; i < d.size(); ++i)
        if (d[i].src == kBenign) HP_CHECK(d[i].action == Action::ALLOW);
    HP_CHECK(d.back().src == kBenign);
    HP_CHECK(d[d.size() - 2].action == Action::REDIRECT && d[d.size() - 2].src == kScanner);
}

HP_TEST(tick_ends_bans_and_evicts_idle_sources) {
    Engine eng(test_cfg());
    SimClock clock;
    eng.on_event(mk_event(0, kScanner, 2222));
    clock.set(61 * S);
    eng.tick(clock.now());
    HP_CHECK_EQ(eng.stats().bans_expired, 1u);
    HP_CHECK_EQ(eng.tracked_sources(), 1u);  // quiet, but not idle long enough yet
    clock.set(400 * S);
    eng.tick(clock.now());
    HP_CHECK_EQ(eng.tracked_sources(), 0u);
    HP_CHECK_EQ(eng.stats().sources_evicted, 1u);
}

HP_TEST(active_sources_are_not_evicted_and_quiet_ones_are) {
    Engine eng(test_cfg());
    for (int i = 0; i <= 4; ++i) eng.on_event(mk_event(i * 100 * S, kBenign, 8080));  // 0..400 s
    HP_CHECK_EQ(eng.tracked_sources(), 1u);
    HP_CHECK_EQ(eng.stats().sources_evicted, 0u);
    eng.on_event(mk_event(1000 * S, kBenign, 8080));  // silent for 600 s: forgotten, then re-created
    HP_CHECK_EQ(eng.stats().sources_evicted, 1u);
    HP_CHECK_EQ(eng.tracked_sources(), 1u);
}

HP_TEST(stats_count_events_and_decisions) {
    Engine eng(test_cfg());
    run_events(eng, {mk_event(0, kScanner, 2222), mk_event(S, kScanner, 80), mk_event(S, kBenign, 8080)});
    const auto s = eng.stats();
    HP_CHECK_EQ(s.events, 3u);
    HP_CHECK_EQ(s.decisions[static_cast<int>(Action::REDIRECT)], 2u);
    HP_CHECK_EQ(s.decisions[static_cast<int>(Action::ALLOW)], 1u);
    HP_CHECK_EQ(s.redirects_started, 1u);
    HP_CHECK_EQ(s.tracked_sources, 2u);
}

HP_TEST(config_reads_only_core_keys_with_defaults) {
    Config c;
    c.parse("core.port_sweep_distinct = 5\ncore.score_decay_per_min = 60\ncore.ban_s = 30\n"
            "gw.trap_ports = 2222, 3306\n");
    const EngineConfig e = EngineConfig::from_config(c);
    HP_CHECK_EQ(e.port_sweep_distinct, 5u);
    HP_CHECK_EQ(e.decay_per_s, 1.0);
    HP_CHECK_EQ(e.ban_us, 30 * S);
    HP_CHECK_EQ(e.syn_rate_max, 50u);         // default
    HP_CHECK_EQ(e.points_badflags, 40.0);     // default: one packet WATCH, two REDIRECT
    HP_CHECK_EQ(e.idle_us, 300 * S);          // default
    HP_CHECK(e.trap_ports.empty());           // gw.* is the caller's to pass in
}

HP_TEST(syn_window_is_independent_of_sweep_window) {
    // 120 SYNs to one port, 100 ms apart: 10 per second.
    std::vector<Event> evs;
    for (int i = 0; i < 120; ++i) evs.push_back(make_syn(i * 100000ull, kScanner, kServer, 40000, 80));

    EngineConfig shared = test_cfg();  // 10 s SYN window: 100 SYNs inside it, so it fires
    Engine a(shared);
    HP_CHECK(run_events(a, evs)[50].action == Action::WATCH);

    EngineConfig shorter = test_cfg();  // 1 s SYN window: never more than ~10 in it
    shorter.syn_window_us = 1 * S;
    Engine b(shorter);
    for (const Decision& d : run_events(b, evs)) HP_CHECK(d.action == Action::ALLOW);

    // Changing the sweep window must not change SYN behavior.
    EngineConfig longer_sweep = test_cfg();
    longer_sweep.sweep_window_us = 60 * S;
    Engine c(longer_sweep);
    HP_CHECK(run_events(c, evs)[50].action == Action::WATCH);
}

HP_TEST(sweep_window_is_independent_of_syn_window) {
    std::vector<Event> evs;  // a slow sweep: a new port every 5 s (10 ports in 45 s)
    for (int i = 0; i < 12; ++i)
        evs.push_back(mk_event(i * 5 * S, kScanner, static_cast<std::uint16_t>(1000 + i)));

    Engine dflt(test_cfg());  // 10 s sweep window: at most 2-3 ports per window
    for (const Decision& d : run_events(dflt, evs)) HP_CHECK(d.action == Action::ALLOW);

    EngineConfig wide = test_cfg();
    wide.sweep_window_us = 60 * S;  // the same scan is now caught...
    wide.syn_window_us = 1 * S;     // ...regardless of the SYN window
    Engine e(wide);
    auto d = run_events(e, evs);
    HP_CHECK(d[8].action == Action::ALLOW);
    HP_CHECK(d[9].action == Action::WATCH);  // 10th distinct port, at t = 45 s
    HP_CHECK(d[9].reason == Reason::PORT_SWEEP);
}

HP_TEST(config_windows_default_to_the_sweep_window_and_old_key_is_ignored) {
    Config none;
    EngineConfig e = EngineConfig::from_config(none);
    HP_CHECK_EQ(e.sweep_window_us, 10 * S);
    HP_CHECK_EQ(e.syn_window_us, 10 * S);
    HP_CHECK_EQ(e.auth_window_us, 10 * S);

    Config old_file;  // written before the separate windows existed
    old_file.parse("core.port_sweep_window_s = 20\ncore.syn_rate_per_window = 70\n");
    e = EngineConfig::from_config(old_file);
    HP_CHECK_EQ(e.sweep_window_us, 20 * S);
    HP_CHECK_EQ(e.syn_window_us, 20 * S);  // inherits the sweep window
    HP_CHECK_EQ(e.syn_rate_max, 50u);      // old key name no longer read: the default applies

    Config sep;
    sep.parse("core.port_sweep_window_s = 20\ncore.syn_rate_window_s = 3\n"
              "core.bruteforce_window_s = 30\ncore.syn_rate_max = 40\ncore.syn_rate_per_window = 70\n");
    e = EngineConfig::from_config(sep);
    HP_CHECK_EQ(e.sweep_window_us, 20 * S);
    HP_CHECK_EQ(e.syn_window_us, 3 * S);
    HP_CHECK_EQ(e.auth_window_us, 30 * S);
    HP_CHECK_EQ(e.syn_rate_max, 40u);  // new key wins over the old one
}

HP_TEST(sweep_split_across_a_window_boundary_is_still_caught) {
    // 9 ports at the end of one 10 s window and 9 more at the start of the next.
    // A tumbling window would see 9 + 9 and never fire; a sliding window sees 18.
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (int i = 0; i < 9; ++i) evs.push_back(mk_event(9 * S + i * S / 10, kScanner, static_cast<std::uint16_t>(100 + i)));
    for (int i = 0; i < 9; ++i) evs.push_back(mk_event(10 * S + S / 10 + i * S / 10, kScanner, static_cast<std::uint16_t>(200 + i)));
    auto d = run_events(eng, evs);
    HP_CHECK(d[8].action == Action::ALLOW);   // 9 distinct so far
    HP_CHECK(d[9].action == Action::WATCH);   // the 10th distinct port inside 10 s
    HP_CHECK(d[9].reason == Reason::PORT_SWEEP);
}

HP_TEST(port_leaving_the_window_stops_counting) {
    EngineConfig cfg = test_cfg();
    cfg.slow_sweep_distinct = 0;  // this test is about the short window alone
    Engine eng(cfg);
    std::vector<Event> evs;
    for (int i = 0; i < 9; ++i) evs.push_back(mk_event(i * S / 10, kScanner, static_cast<std::uint16_t>(100 + i)));
    // The first batch is 10+ s old by now, so it no longer counts toward the 10 distinct.
    for (int i = 0; i < 9; ++i) evs.push_back(mk_event(11 * S + i * S / 10, kScanner, static_cast<std::uint16_t>(200 + i)));
    for (const Decision& d : run_events(eng, evs)) HP_CHECK(d.action == Action::ALLOW);
}

// The sliding port window against a brute-force model, on one noisy source. Rig
// the scoring so that decision.score == number of PORT_SWEEP firings so far.
HP_TEST(sliding_sweep_matches_brute_force) {
    EngineConfig c;  // no trap ports
    c.sweep_window_us = 5 * S;
    c.port_sweep_distinct = 7;
    c.slow_sweep_distinct = 0;  // the long window has its own model below
    c.points_sweep = 1;
    c.score_watch = 1;
    c.score_redirect = 1e9;
    c.score_block = 1e9;
    c.decay_per_s = 0.0;
    Engine eng(c);

    std::mt19937 rng(8);
    std::map<std::uint16_t, TimeUs> live;  // port -> last probe time
    TimeUs t = 0;
    std::uint64_t fires = 0;
    for (int i = 0; i < 5000; ++i) {
        t += rng() % 1500000;
        const std::uint16_t port = static_cast<std::uint16_t>(rng() % 25);
        for (auto it = live.begin(); it != live.end();) it = (it->second + c.sweep_window_us <= t) ? live.erase(it) : std::next(it);
        live[port] = t;
        if (live.size() >= c.port_sweep_distinct) {
            ++fires;
            live.clear();
        }
        const Decision d = eng.on_event(mk_event(t, kScanner, port));
        HP_CHECK_EQ(d.score, fires);
        if (d.score != fires) break;
    }
    HP_CHECK(fires > 50);  // the trace really keeps tripping the rule
}

// The same model for the long window: the fast rule is out of reach, so only the slow rule fires.
HP_TEST(slow_sliding_sweep_matches_brute_force) {
    EngineConfig c;
    c.sweep_window_us = 1 * S;
    c.port_sweep_distinct = 1000;
    c.slow_sweep_window_us = 60 * S;
    c.slow_sweep_distinct = 9;
    c.points_slow_sweep = 1;
    c.score_watch = 1;
    c.score_redirect = 1e9;
    c.score_block = 1e9;
    c.decay_per_s = 0.0;
    Engine eng(c);

    std::mt19937 rng(21);
    std::map<std::uint16_t, TimeUs> live;
    TimeUs t = 0;
    std::uint64_t fires = 0;
    for (int i = 0; i < 5000; ++i) {
        t += rng() % 12000000;
        const std::uint16_t port = static_cast<std::uint16_t>(rng() % 40);
        for (auto it = live.begin(); it != live.end();) it = (it->second + c.slow_sweep_window_us <= t) ? live.erase(it) : std::next(it);
        live[port] = t;
        if (live.size() >= c.slow_sweep_distinct) {
            ++fires;
            live.clear();
        }
        const Decision d = eng.on_event(mk_event(t, kScanner, port));
        HP_CHECK_EQ(d.score, fires);
        if (d.score != fires) break;
    }
    HP_CHECK(fires > 50);
    HP_CHECK_EQ(eng.stats().slow_sweep_hits, fires);
}

HP_TEST(stats_record_has_the_stat_schema) {
    Engine eng(test_cfg());
    run_events(eng, {mk_event(0, kScanner, 2222), mk_event(S, kScanner, 80), mk_event(S, kBenign, 8080)});
    const LogRecord r = eng.stats_record(5 * S);
    HP_CHECK(r.type == "stat");
    HP_CHECK_EQ(r.t, 5 * S);
    HP_CHECK(r.find("events") != nullptr && r.find("events")->value == "3");
    HP_CHECK(r.find("tracked_sources") != nullptr && r.find("tracked_sources")->value == "2");
    HP_CHECK(r.find("redirect") != nullptr && r.find("redirect")->value == "2");
    HP_CHECK(r.find("allow") != nullptr && r.find("allow")->value == "1");
    HP_CHECK(r.to_json().find("\"type\":\"stat\"") != std::string::npos);
}

// In "resolved" SYN mode Split B emits SYN_ONLY after the handshake fails, as a
// synthesized event. The engine must count it whatever EventKind B gives it.
HP_TEST(resolved_hints_count_whatever_the_event_kind) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (int i = 0; i < 10; ++i)
        evs.push_back(mk_event(30 * S + i * S / 10, kScanner, static_cast<std::uint16_t>(100 + i),
                               i % 2 ? EventKind::CONN_CLOSE : EventKind::PAYLOAD_HINT, ScanHint::SYN_ONLY));
    auto d = run_events(eng, evs);
    HP_CHECK(d[8].action == Action::ALLOW);
    HP_CHECK(d[9].action == Action::WATCH);  // 10th distinct probed port
    HP_CHECK(d[9].reason == Reason::PORT_SWEEP);

    // The same kinds WITHOUT a probe hint are bookkeeping, never a probe.
    Engine quiet(test_cfg());
    std::vector<Event> none;
    for (int i = 0; i < 30; ++i)
        none.push_back(mk_event(i * 1000ull, kBenign, static_cast<std::uint16_t>(100 + i), EventKind::CONN_CLOSE));
    for (const Decision& x : run_events(quiet, none)) HP_CHECK(x.action == Action::ALLOW);
}

// ---- BAD_FLAGS ----------------------------------------------------------------
static Event bad_flag_packet(TimeUs ts, Ipv4 src, std::uint16_t dport, ScanHint hint) {
    return mk_event(ts, src, dport, EventKind::PACKET, hint);
}

HP_TEST(one_bad_flags_packet_watches_a_second_redirects) {
    for (ScanHint h : {ScanHint::FIN, ScanHint::NULL_SCAN, ScanHint::XMAS}) {
        Engine eng(test_cfg());
        auto d = run_events(eng, {bad_flag_packet(1 * S, kScanner, 80, h),
                                  bad_flag_packet(2 * S, kScanner, 81, h)});
        HP_CHECK(d[0].action == Action::WATCH);  // a forged source cannot be redirected by one packet
        HP_CHECK(d[0].reason == Reason::BAD_FLAGS);
        HP_CHECK_EQ(d[0].score, 40);
        HP_CHECK(d[1].action == Action::REDIRECT);
        HP_CHECK(d[1].reason == Reason::BAD_FLAGS);
    }
}

HP_TEST(bad_flags_second_packet_must_come_soon_enough) {
    Engine slow(test_cfg());  // 40 - 0.5 * 45 + 40 = 57.5 < 60: still only WATCH
    auto d = run_events(slow, {bad_flag_packet(0, kScanner, 80, ScanHint::XMAS),
                               bad_flag_packet(45 * S, kScanner, 81, ScanHint::XMAS)});
    HP_CHECK(d[1].action == Action::WATCH);
    Engine ok(test_cfg());  // 40 - 0.5 * 35 + 40 = 62.5 >= 60
    d = run_events(ok, {bad_flag_packet(0, kScanner, 80, ScanHint::XMAS),
                        bad_flag_packet(35 * S, kScanner, 81, ScanHint::XMAS)});
    HP_CHECK(d[1].action == Action::REDIRECT);
    Engine stray(test_cfg());  // a lone stray packet decays away completely
    d = run_events(stray, {bad_flag_packet(0, kScanner, 80, ScanHint::NULL_SCAN),
                           bad_flag_packet(100 * S, kScanner, 80, ScanHint::NULL_SCAN)});
    HP_CHECK(d[0].action == Action::WATCH);
    HP_CHECK(d[1].action == Action::WATCH);
}

HP_TEST(null_scan_of_1000_ports_never_blocks_on_the_first_offence) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (std::uint16_t p = 1; p <= 1000; ++p)
        evs.push_back(bad_flag_packet(p * S / 100, kScanner, p, ScanHint::NULL_SCAN));  // 10 ms apart
    auto d = run_events(eng, evs);
    HP_CHECK(d[0].action == Action::WATCH);
    HP_CHECK(d[1].action == Action::REDIRECT);
    for (const Decision& x : d) HP_CHECK(x.action != Action::BLOCK);
    for (std::size_t i = 1; i < d.size(); ++i) HP_CHECK(d[i].action == Action::REDIRECT);  // sticky
    HP_CHECK_EQ(eng.stats().redirects_started, 1u);
    HP_CHECK_EQ(eng.stats().blocks_started, 0u);
}

// The same scan continuing after the 60 s ban has lapsed is a repeat offence.
HP_TEST(scan_that_continues_after_the_ban_escalates_to_block) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (std::uint16_t p = 1; p <= 1000; ++p)
        evs.push_back(bad_flag_packet(p * S / 10, kScanner, p, ScanHint::NULL_SCAN));  // 100 ms apart, 100 s
    auto d = run_events(eng, evs);
    std::size_t first_block = d.size();
    for (std::size_t i = 0; i < d.size(); ++i)
        if (d[i].action == Action::BLOCK) { first_block = i; break; }
    HP_CHECK(first_block < d.size());
    HP_CHECK(first_block >= 1);
    HP_CHECK((first_block + 1) * S / 10 >= d[1].expires);  // never before the REDIRECT ban ended
    HP_CHECK_EQ(eng.stats().redirects_started, 1u);
    HP_CHECK_EQ(eng.stats().blocks_started, 1u);
}

// Regression: leftover score from an earlier ban (here ~79) must not stop the
// rules from firing when the same source keeps attacking after the ban lapses.
HP_TEST(leftover_score_does_not_blind_the_rules_after_a_ban) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (std::uint16_t p = 1; p <= 20; ++p)  // two sweeps' worth: REDIRECT at ~79.5
        evs.push_back(make_syn(p * 100000ull, kScanner, kServer, 40000, p));
    for (std::uint16_t i = 0; i < 10; ++i)   // ban lapses at 62 s; sweep again at once
        evs.push_back(mk_event(62 * S + 500000 + i * 100000ull, kScanner, static_cast<std::uint16_t>(100 + i)));
    auto d = run_events(eng, evs);
    HP_CHECK(d[19].action == Action::REDIRECT);
    HP_CHECK(d[28].action == Action::WATCH);   // 9 of the new ports: nothing fired yet
    HP_CHECK(d[29].action == Action::BLOCK);   // 10th distinct port: repeat offence
    HP_CHECK(d[29].reason == Reason::PORT_SWEEP);
}

// ---- ACLs ---------------------------------------------------------------------
HP_TEST(parse_cidr_accepts_good_and_rejects_bad_input) {
    using hp::core::AclEntry;
    using hp::core::parse_cidr;
    AclEntry a;
    HP_CHECK(parse_cidr("10.0.0.0/8", a));
    HP_CHECK(a.prefix == make_ipv4(10, 0, 0, 0).v && a.len == 8u);
    HP_CHECK(parse_cidr(" 192.168.1.5 ", a));  // bare address = /32
    HP_CHECK(a.prefix == make_ipv4(192, 168, 1, 5).v && a.len == 32u);
    HP_CHECK(parse_cidr("0.0.0.0/0", a));
    HP_CHECK(a.len == 0u);
    for (const char* bad : {"", "   ", "10.0.0/8", "10.0.0.0.0", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/-1",
                            "10.0.0.0/8x", "256.1.1.1", "1.2.3.", "a.b.c.d", "1..2.3", "10.0.0.0//8", "1.2.3.4/ 8"}) {
        AclEntry keep;
        keep.prefix = 7;
        keep.len = 7;
        HP_CHECK(!parse_cidr(bad, keep));
        HP_CHECK(keep.prefix == 7u && keep.len == 7u);  // untouched on failure
    }
}

HP_TEST(config_reads_acl_lists_and_counts_bad_entries) {
    Config c;
    c.parse("core.acl_allow = 10.0.0.0/24, 192.168.1.5\ncore.acl_block = 203.0.113.0/24, nonsense, 10.0.0.0/40\n");
    const EngineConfig e = EngineConfig::from_config(c);
    HP_CHECK_EQ(e.acl_allow.size(), 2u);
    HP_CHECK_EQ(e.acl_block.size(), 1u);
    HP_CHECK_EQ(e.acl_rejected.size(), 2u);
    HP_CHECK(e.acl_rejected.size() == 2u && e.acl_rejected[0] == "nonsense" && e.acl_rejected[1] == "10.0.0.0/40");
}

static EngineConfig acl_cfg() {
    EngineConfig c = test_cfg();
    c.acl_allow = {{make_ipv4(10, 0, 0, 0).v, 24}};
    c.acl_block = {{make_ipv4(203, 0, 113, 0).v, 24}, {make_ipv4(10, 0, 0, 0).v, 8}};
    return c;
}

HP_TEST(blocklist_blocks_without_tracking_state) {
    Engine eng(acl_cfg());
    auto d = run_events(eng, {mk_event(5 * S, make_ipv4(203, 0, 113, 77), 8080)});
    HP_CHECK(d[0].action == Action::BLOCK);
    HP_CHECK(d[0].reason == Reason::ACL_BLOCK);
    HP_CHECK_EQ(d[0].score, 90);
    HP_CHECK_EQ(d[0].expires, 0u);  // static ACL: no expiry
    HP_CHECK_EQ(eng.tracked_sources(), 0u);  // listed sources cost no memory
    HP_CHECK_EQ(eng.stats().acl_blocked, 1u);
}

HP_TEST(allowlist_always_wins_over_blocklist_and_rules) {
    Engine eng(acl_cfg());  // 10.0.0.0/24 is allowed, although 10.0.0.0/8 is blocked
    const Ipv4 trusted = make_ipv4(10, 0, 0, 5), outsider = make_ipv4(10, 1, 0, 5);
    std::vector<Event> evs;
    evs.push_back(mk_event(S, trusted, 2222));  // a trap hit from an allowlisted address
    for (std::uint16_t p = 1; p <= 30; ++p) evs.push_back(mk_event(2 * S + p, trusted, p));  // and a sweep
    evs.push_back(mk_event(3 * S, outsider, 80));  // inside the /8 block but outside the allowed /24
    auto d = run_events(eng, evs);
    for (std::size_t i = 0; i + 1 < d.size(); ++i) {
        HP_CHECK(d[i].action == Action::ALLOW);
        HP_CHECK(d[i].reason == Reason::ACL_ALLOW);
    }
    HP_CHECK(d.back().action == Action::BLOCK);
    HP_CHECK(d.back().reason == Reason::ACL_BLOCK);
    HP_CHECK_EQ(eng.tracked_sources(), 0u);
    HP_CHECK_EQ(eng.stats().acl_allowed, 31u);
    HP_CHECK_EQ(eng.stats().acl_blocked, 1u);
}

HP_TEST(unlisted_sources_are_still_detected_with_acls_configured) {
    Engine eng(acl_cfg());
    auto d = run_events(eng, {mk_event(S, kScanner /* 10.0.0.5: allowed! */, 2222),
                              mk_event(S, make_ipv4(172, 16, 0, 9), 2222)});
    HP_CHECK(d[0].action == Action::ALLOW);  // 10.0.0.5 is inside the allowed /24
    HP_CHECK(d[1].action == Action::REDIRECT);
    HP_CHECK(d[1].reason == Reason::TRAP_HIT);
}

HP_TEST(default_route_block_with_one_allowed_host) {
    EngineConfig c = test_cfg();
    c.acl_block = {{0, 0}};                           // 0.0.0.0/0: everything
    c.acl_allow = {{make_ipv4(10, 0, 0, 9).v, 32}};   // except one host
    Engine eng(c);
    auto d = run_events(eng, {mk_event(S, make_ipv4(10, 0, 0, 9), 80), mk_event(S, make_ipv4(10, 0, 0, 10), 80)});
    HP_CHECK(d[0].action == Action::ALLOW);
    HP_CHECK(d[1].action == Action::BLOCK);
}

// An immediate BLOCK on the very first event: the "needs a prior REDIRECT" strike rule
// applies only to score-based escalation, never to the static blocklist.
HP_TEST(blocklist_block_is_immediate_and_needs_no_strike) {
    Engine eng(acl_cfg());
    auto d = run_events(eng, {mk_event(S, make_ipv4(203, 0, 113, 5), 80),
                              mk_event(2 * S, make_ipv4(203, 0, 113, 5), 80)});
    HP_CHECK(d[0].action == Action::BLOCK && d[0].reason == Reason::ACL_BLOCK);
    HP_CHECK(d[1].action == Action::BLOCK);
    HP_CHECK_EQ(eng.stats().redirects_started, 0u);
}

// Precedence is "allow always wins", not "most specific wins": an allowed /24 beats a
// more specific blocked /32 inside it. (The reverse overlap is covered above.)
HP_TEST(allow_beats_a_more_specific_block) {
    EngineConfig c = test_cfg();
    c.acl_allow = {{make_ipv4(10, 0, 0, 0).v, 24}};
    c.acl_block = {{make_ipv4(10, 0, 0, 5).v, 32}};
    Engine eng(c);
    auto d = run_events(eng, {mk_event(S, make_ipv4(10, 0, 0, 5), 80)});
    HP_CHECK(d[0].action == Action::ALLOW);
    HP_CHECK(d[0].reason == Reason::ACL_ALLOW);
}

// ---- Policy matrix ----------------------------------------------------------------
// States x events (6 x 6 = 36), one expected (action, reason) per cell. It documents the whole
// policy in one place and catches state-machine errors of the kind the old rule
// guard had (a lapsed ban with a high leftover score blinding the rules).
// The event sequence is applied to ONE source after the state's setup events.
namespace {
using Gen = std::vector<Event> (*)(TimeUs);
std::vector<Event> g_trap(TimeUs t) { return {mk_event(t, kScanner, 2222)}; }
std::vector<Event> g_sweep(TimeUs t) {  // 10 new distinct ports, 10 ms apart
    std::vector<Event> v;
    for (int i = 0; i < 10; ++i) v.push_back(mk_event(t + i * 10000ull, kScanner, static_cast<std::uint16_t>(5000 + i)));
    return v;
}
std::vector<Event> g_syn(TimeUs t) {  // 51 SYNs to one port, 1 ms apart
    std::vector<Event> v;
    for (int i = 0; i < 51; ++i) v.push_back(make_syn(t + i * 1000ull, kScanner, kServer, 40000, 80));
    return v;
}
std::vector<Event> g_flag(TimeUs t) { return {bad_flag_packet(t, kScanner, 9000, ScanHint::NULL_SCAN)}; }
std::vector<Event> g_benign(TimeUs t) { return {mk_event(t, kScanner, 8080)}; }
std::vector<Event> g_auth(TimeUs t) {  // 5 failed decoy logins, 10 ms apart (the default threshold)
    std::vector<Event> v;
    for (int i = 0; i < 5; ++i) v.push_back(mk_auth(t + i * 10000ull, kScanner));
    return v;
}

std::vector<Event> s_clean() { return {}; }
std::vector<Event> s_watch() { return {bad_flag_packet(0, kScanner, 9000, ScanHint::XMAS)}; }  // score 40
std::vector<Event> s_banned() { return {mk_event(0, kScanner, 2222)}; }  // REDIRECT until 60 s
std::vector<Event> s_lapsed() {  // two sweeps: REDIRECT at ~79.5 until 62 s, then the ban lapses
    std::vector<Event> v;
    for (std::uint16_t p = 1; p <= 20; ++p) v.push_back(make_syn(p * 100000ull, kScanner, kServer, 40000, p));
    return v;
}
std::vector<Event> s_blocked() { return {mk_event(0, kScanner, 2222), mk_event(70 * S, kScanner, 2222)}; }  // BLOCK until 670 s
std::vector<Event> s_amnesty() { return {mk_event(0, kScanner, 2222)}; }  // long silence: score back to 0

struct Cell { Action action; Reason reason; };
struct Row {
    const char* name;
    std::vector<Event> (*setup)();
    TimeUs apply_at;
    Cell cells[6];  // trap, sweep, syn burst, bad flag, benign, brute force
};
}  // namespace

HP_TEST(policy_matrix_states_by_events) {
    const Gen gens[6] = {g_trap, g_sweep, g_syn, g_flag, g_benign, g_auth};
    const char* event_names[6] = {"trap", "sweep", "syn-burst", "bad-flag", "benign", "brute-force"};
    const Cell R_TRAP = {Action::REDIRECT, Reason::TRAP_HIT}, B_TRAP = {Action::BLOCK, Reason::TRAP_HIT};
    const Cell R_BF = {Action::REDIRECT, Reason::BRUTE_FORCE};  // 60 points; alone it never goes past REDIRECT
    const Row rows[] = {
        {"clean", s_clean, 1 * S,
         {R_TRAP, {Action::WATCH, Reason::PORT_SWEEP}, {Action::WATCH, Reason::SYN_RATE},
          {Action::WATCH, Reason::BAD_FLAGS}, {Action::ALLOW, Reason::NONE}, R_BF}},
        // WATCH (score 40) + any offence = REDIRECT, never BLOCK on the first ban
        {"watch", s_watch, 1 * S,
         {R_TRAP, {Action::REDIRECT, Reason::PORT_SWEEP}, {Action::REDIRECT, Reason::SYN_RATE},
          {Action::REDIRECT, Reason::BAD_FLAGS}, {Action::WATCH, Reason::BAD_FLAGS}, R_BF}},
        // banned: sticky, whatever arrives
        // (a brute-force burst only lengthens the ban and relabels it BRUTE_FORCE: still REDIRECT)
        {"banned", s_banned, 5 * S, {R_TRAP, R_TRAP, R_TRAP, R_TRAP, R_TRAP, R_BF}},
        // ban lapsed, score still ~79: a fresh offence is a repeat -> BLOCK; no offence -> only WATCH
        {"lapsed", s_lapsed, 63 * S,
         {B_TRAP, {Action::BLOCK, Reason::PORT_SWEEP}, {Action::BLOCK, Reason::SYN_RATE},
          {Action::BLOCK, Reason::BAD_FLAGS}, {Action::WATCH, Reason::PORT_SWEEP},
          R_BF}},  // brute force alone is capped at REDIRECT even for a repeat offender
        // blocked: attempts are ignored entirely (sticky, reason unchanged)
        {"blocked", s_blocked, 100 * S, {B_TRAP, B_TRAP, B_TRAP, B_TRAP, B_TRAP, B_TRAP}},
        // amnesty: the score decayed to 0 and strikes were cleared, so it is a first offence again
        {"amnesty", s_amnesty, 1000 * S,
         {R_TRAP, {Action::WATCH, Reason::PORT_SWEEP}, {Action::WATCH, Reason::SYN_RATE},
          {Action::WATCH, Reason::BAD_FLAGS}, {Action::ALLOW, Reason::NONE}, R_BF}},
    };
    for (const Row& row : rows) {
        for (int ev = 0; ev < 6; ++ev) {
            EngineConfig c = test_cfg();
            c.idle_us = 1000000 * S;  // keep the source in the table: this tests policy, not eviction
            Engine eng(c);
            run_events(eng, row.setup());
            const Decision d = run_events(eng, gens[ev](row.apply_at)).back();
            const bool ok = d.action == row.cells[ev].action && d.reason == row.cells[ev].reason;
            if (!ok)
                std::fprintf(stderr, "  matrix cell [%s x %s]: got action %d reason %d, expected action %d reason %d\n",
                             row.name, event_names[ev], static_cast<int>(d.action), static_cast<int>(d.reason),
                             static_cast<int>(row.cells[ev].action), static_cast<int>(row.cells[ev].reason));
            HP_CHECK(ok);
        }
    }
}

// KNOWN LIMIT, pinned so a change is deliberate (NOTES.md #9): stateless bad-flag
// packets can be forged, and three of them spread over ~100 s walk an innocent
// address from WATCH to REDIRECT to a 600 s BLOCK. Making BLOCK need a signal that
// cannot be spoofed (a completed connection, decoy credentials) would end this.
HP_TEST(three_forged_bad_flag_packets_escalate_to_block_known_limit) {
    Engine eng(test_cfg());
    auto d = run_events(eng, {bad_flag_packet(0, kScanner, 80, ScanHint::NULL_SCAN),
                              bad_flag_packet(10 * S, kScanner, 80, ScanHint::NULL_SCAN),
                              bad_flag_packet(100 * S, kScanner, 80, ScanHint::NULL_SCAN)});
    HP_CHECK(d[0].action == Action::WATCH);
    HP_CHECK(d[1].action == Action::REDIRECT);  // 35 + 40 = 75, frozen during the 60 s ban
    HP_CHECK(d[2].action == Action::BLOCK);     // 75 - 15 + 40 = 100 >= 90 with one strike on record
    HP_CHECK_EQ(d[2].expires, 100 * S + 600 * S);
}

// ---- LRU cap on tracked sources --------------------------------------------------
static Ipv4 src_n(unsigned n) { return make_ipv4(10, 9, static_cast<unsigned>((n >> 8) & 0xFF), static_cast<unsigned>(n & 0xFF)); }

HP_TEST(cap_bounds_tracked_sources_and_memory) {
    EngineConfig c = test_cfg();
    c.max_tracked_sources = 100;
    Engine eng(c);
    for (unsigned i = 0; i < 10000; ++i) {
        eng.on_event(mk_event(i * 1000ull, src_n(i), 8080));
        HP_CHECK(eng.tracked_sources() <= 100u);
    }
    HP_CHECK_EQ(eng.tracked_sources(), 100u);
    HP_CHECK_EQ(eng.stats().cap_evicted, 9900u);
    HP_CHECK(eng.slots_allocated() <= 100u);  // evicted slots are recycled, never grown
    HP_CHECK_EQ(eng.pending_expiries(), 0u);  // no bans, so nothing in the heap
}

HP_TEST(cap_evicts_the_least_recently_seen_source) {
    EngineConfig c = test_cfg();
    c.max_tracked_sources = 3;
    Engine eng(c);
    const Ipv4 A = src_n(1), B = src_n(2), C = src_n(3), D = src_n(4), B2 = src_n(2);
    auto flag = [&](TimeUs t, Ipv4 who) { return bad_flag_packet(t, who, 80, ScanHint::NULL_SCAN); };
    run_events(eng, {flag(1 * S, A), flag(2 * S, B), flag(3 * S, C),   // each WATCH (score 40)
                     mk_event(4 * S, A, 8080),                          // A is now the most recent
                     mk_event(5 * S, D, 8080)});                        // full: B (oldest) is evicted
    HP_CHECK_EQ(eng.stats().cap_evicted, 1u);
    auto d = run_events(eng, {flag(6 * S, A), flag(7 * S, B2)});
    HP_CHECK(d[0].action == Action::REDIRECT);  // A was remembered: 37.5 + 40
    HP_CHECK(d[1].action == Action::WATCH);     // B was forgotten: a fresh source, first stray packet
}

HP_TEST(banned_sources_survive_a_flood_of_new_sources) {
    EngineConfig c = test_cfg();
    c.max_tracked_sources = 50;
    Engine eng(c);
    const Ipv4 victim = src_n(60000);
    auto first = run_events(eng, {mk_event(1 * S, victim, 2222)});
    HP_CHECK(first[0].action == Action::REDIRECT);
    for (unsigned i = 0; i < 1000; ++i) eng.on_event(mk_event(2 * S + i * 1000ull, src_n(i), 8080));
    auto later = run_events(eng, {mk_event(4 * S, victim, 8080)});
    HP_CHECK(later[0].action == Action::REDIRECT);  // still banned: the flood evicted only unbanned sources
    HP_CHECK_EQ(later[0].expires, first[0].expires);
    HP_CHECK_EQ(eng.tracked_sources(), 50u);
    HP_CHECK_EQ(eng.stats().banned_evicted, 0u);
}

// What happens when EVERY tracked source is banned and a new one arrives: the oldest
// ban is sacrificed (counted in banned_evicted). A flood of banned sources can
// therefore launder a ban; this is the documented cost of a hard memory bound.
HP_TEST(when_every_source_is_banned_the_oldest_ban_is_evicted) {
    EngineConfig c = test_cfg();
    c.max_tracked_sources = 2;
    Engine eng(c);
    const Ipv4 A = src_n(1), B = src_n(2), C = src_n(3);
    auto d = run_events(eng, {mk_event(1 * S, A, 2222), mk_event(2 * S, B, 2222), mk_event(3 * S, C, 2222)});
    for (const Decision& x : d) HP_CHECK(x.action == Action::REDIRECT);
    HP_CHECK_EQ(eng.stats().banned_evicted, 1u);
    HP_CHECK_EQ(eng.tracked_sources(), 2u);
    auto again = run_events(eng, {mk_event(5 * S, A, 8080)});  // A's ban was evicted with it
    HP_CHECK(again[0].action == Action::ALLOW);
    HP_CHECK_EQ(eng.stats().banned_evicted, 2u);
}

HP_TEST(expiry_heap_stays_bounded_under_banned_churn) {
    EngineConfig c = test_cfg();
    c.max_tracked_sources = 50;
    Engine eng(c);
    std::size_t worst = 0;
    for (unsigned i = 0; i < 5000; ++i) {  // every event is a new source hitting a trap: a ban each
        eng.on_event(mk_event(i * 1000ull, src_n(i), 2222));
        worst = std::max(worst, eng.pending_expiries());
        HP_CHECK(eng.tracked_sources() <= 50u);
    }
    HP_CHECK(worst <= 2 * 50u + 64u);  // stale entries are compacted, not accumulated
    eng.tick(5 * S + 61 * S);          // every surviving ban lapses
    HP_CHECK_EQ(eng.pending_expiries(), 0u);
    HP_CHECK(eng.stats().bans_expired >= 50u);
}

HP_TEST(cap_zero_means_unlimited) {
    EngineConfig c = test_cfg();
    c.max_tracked_sources = 0;
    Engine eng(c);
    for (unsigned i = 0; i < 500; ++i) eng.on_event(mk_event(i * 1000ull, src_n(i), 8080));
    HP_CHECK_EQ(eng.tracked_sources(), 500u);
    HP_CHECK_EQ(eng.stats().cap_evicted, 0u);
}

HP_TEST(config_reads_the_cap) {
    Config c;
    c.parse("core.max_tracked_sources = 7\n");
    HP_CHECK_EQ(EngineConfig::from_config(c).max_tracked_sources, 7u);
    HP_CHECK_EQ(EngineConfig::from_config(Config()).max_tracked_sources, 100000u);
    Config zero;
    zero.parse("core.max_tracked_sources = 0\n");
    HP_CHECK_EQ(EngineConfig::from_config(zero).max_tracked_sources, 0u);
}

// Same random trace through all hash-table modes: every decision must match.
HP_TEST(chaining_and_open_addressing_engines_agree) {
    std::mt19937 rng(2026);
    std::vector<Event> evs;
    TimeUs t = 0;
    for (int i = 0; i < 40000; ++i) {
        t += rng() % 200000;
        // The active population drifts over time, so old sources go quiet and get evicted.
        const unsigned epoch = static_cast<unsigned>(t / (400 * S));
        const Ipv4 src = make_ipv4(10, 0, static_cast<unsigned>(rng() % 4),
                                   (static_cast<unsigned>(rng() % 60) + epoch * 13u) % 256u);
        std::uint16_t dport = 8080;
        if (rng() % 3 == 0) dport = (rng() % 40 == 0) ? 2222 : static_cast<std::uint16_t>(rng() % 3000);
        const EventKind kind = (rng() % 4 == 0) ? EventKind::PACKET
                               : (rng() % 5 == 0) ? EventKind::AUTH_ATTEMPT : EventKind::CONN_OPEN;
        const ScanHint hint = (rng() % 3 == 0) ? ScanHint::SYN_ONLY : (rng() % 7 == 0 ? ScanHint::FIN : ScanHint::NONE);
        evs.push_back(mk_event(t, src, dport, kind, hint));
    }
    EngineConfig cfg = test_cfg();  // include ACLs so both modes also agree on those paths
    cfg.acl_block = {{make_ipv4(10, 0, 1, 0).v, 24}};
    cfg.acl_allow = {{make_ipv4(10, 0, 2, 0).v, 25}};
    cfg.max_tracked_sources = 150;  // fewer than the ~240 active sources: the cap evicts constantly
    BasicEngine<HashMode::Chaining> a(cfg);
    BasicEngine<HashMode::OpenAddressing> b(cfg);
    BasicEngine<HashMode::Std> st(cfg);
    auto da = run_events(a, evs);
    auto db = run_events(b, evs);
    auto ds = run_events(st, evs);
    HP_CHECK_EQ(da.size(), db.size());
    HP_CHECK_EQ(da.size(), ds.size());
    for (std::size_t i = 0; i < da.size() && i < ds.size(); ++i)
        if (!same(da[i], ds[i])) {
            HP_CHECK(same(da[i], ds[i]));
            break;
        }
    std::size_t flagged = 0, blocks = 0;
    for (std::size_t i = 0; i < da.size() && i < db.size(); ++i) {
        if (!same(da[i], db[i])) {
            HP_CHECK(same(da[i], db[i]));
            break;
        }
        if (da[i].action != Action::ALLOW) ++flagged;
        if (da[i].action == Action::BLOCK) ++blocks;
    }
    a.tick(t);
    b.tick(t);
    HP_CHECK_EQ(a.tracked_sources(), b.tracked_sources());
    HP_CHECK_EQ(a.tracked_sources(), st.tracked_sources());
    HP_CHECK_EQ(a.stats().cap_evicted, b.stats().cap_evicted);
    HP_CHECK(a.stats().cap_evicted > 0);
    HP_CHECK_EQ(a.stats().bans_expired, b.stats().bans_expired);
    HP_CHECK_EQ(a.stats().sources_evicted, b.stats().sources_evicted);
    HP_CHECK(flagged > 100);  // the trace really exercises the rules, bans and expiry
    HP_CHECK(blocks > 0);
    HP_CHECK(a.stats().bans_expired > 0 && a.stats().sources_evicted > 0);
}

// ---- Brute force at the decoy ---------------------------------------------------------
// Policy: a REDIRECT-banned source (the only kind that reaches a decoy) cannot be
// scored further; a burst of failed logins LENGTHENS its ban (capped), is labelled
// BRUTE_FORCE ("latest reason"; stats().brute_force counts causes separately), and brute
// force ALONE never escalates to BLOCK or counts a strike, so the decoy keeps the attacker.
// It still reaches BLOCK if another rule fires on the same event. 60 points when the source
// is not banned yet. Pinned here so a change is deliberate.

// Helper: a source redirected by a trap hit at t = 0 (ban until 60 s, started at 0).
namespace {
void redirect_scanner(Engine& eng) { run_events(eng, {mk_event(0, kScanner, 2222)}); }
}  // namespace

HP_TEST(brute_force_burst_extends_a_redirect_ban_and_never_blocks) {
    Engine eng(test_cfg());
    redirect_scanner(eng);
    std::vector<Event> evs;
    for (int i = 0; i < 5; ++i) evs.push_back(mk_auth(20 * S + i * 100000ull, kScanner));
    const auto d = run_events(eng, evs);
    for (const Decision& x : d) HP_CHECK(x.action == Action::REDIRECT);  // never BLOCK
    HP_CHECK(d[3].reason == Reason::TRAP_HIT && d[3].expires == 60 * S);  // 4 attempts: not yet
    HP_CHECK(d[4].reason == Reason::BRUTE_FORCE);                         // the 5th trips it
    HP_CHECK_EQ(d[4].expires, 20 * S + 400000 + 60 * S);                  // burst time + one ban
    HP_CHECK_EQ(eng.stats().ban_extensions, 1u);
    HP_CHECK_EQ(eng.stats().brute_force_hits, 1u);
    // the source is still redirected after the ORIGINAL 60 s end
    HP_CHECK(run_events(eng, {mk_event(70 * S, kScanner, 80)}).back().action == Action::REDIRECT);
    // ...and released once the extended ban ends
    HP_CHECK(run_events(eng, {mk_event(81 * S, kScanner, 80)}).back().action != Action::REDIRECT);
}

HP_TEST(brute_force_attempts_outside_the_window_do_not_add_up) {
    Engine eng(test_cfg());
    redirect_scanner(eng);
    std::vector<Event> evs;  // 1 attempt every 5 s with a 10 s window: at most 3 in any window
    for (int i = 0; i < 10; ++i) evs.push_back(mk_auth((1 + 5 * i) * S, kScanner));
    for (const Decision& d : run_events(eng, evs)) HP_CHECK(d.reason == Reason::TRAP_HIT);
    HP_CHECK_EQ(eng.stats().ban_extensions, 0u);
}

HP_TEST(brute_force_extension_is_capped_and_pins_nothing) {
    Engine eng(test_cfg());  // ban 60 s, cap 300 s from the ban's start
    redirect_scanner(eng);
    // 150 attempts, one per 2 s, from t = 1 s to 299 s: every 5 attempts (8 s span, inside the
    // 10 s window) is a burst, so the ban is extended again and again until the cap stops it
    std::vector<Event> evs;
    for (int i = 0; i < 150; ++i) evs.push_back(mk_auth((1 + 2 * i) * S, kScanner));
    TimeUs latest_end = 0;
    for (const Decision& d : run_events(eng, evs)) {
        HP_CHECK(d.action == Action::REDIRECT);  // never BLOCK while the ban holds
        latest_end = std::max(latest_end, d.expires);
    }
    HP_CHECK_EQ(latest_end, 300 * S);              // clamped to start + cap, however many bursts
    HP_CHECK(eng.stats().ban_extensions >= 20);    // many small extensions (one per burst) ...
    HP_CHECK_EQ(eng.pending_expiries(), 1u);       // ... but still ONE heap entry for the ban
    // At the cap the ban ends, whatever the attacker does next.
    eng.tick(300 * S);
    HP_CHECK_EQ(eng.stats().bans_expired, 1u);
}

HP_TEST(brute_force_alone_never_blocks_even_past_the_cap) {
    Engine eng(test_cfg());
    redirect_scanner(eng);
    std::vector<Event> evs;  // keep going past the cap: attempts every 2 s for 10 minutes
    for (int i = 0; i < 300; ++i) evs.push_back(mk_auth((1 + 2 * i) * S, kScanner));
    const auto d = run_events(eng, evs);
    for (std::size_t i = 0; i < d.size(); ++i) {
        const TimeUs t = (1 + 2 * i) * S;
        HP_CHECK(d[i].action != Action::BLOCK);
        if (t < 300 * S) HP_CHECK(d[i].action == Action::REDIRECT);  // inside the capped ban
    }
    HP_CHECK_EQ(eng.stats().blocks_started, 0u);
    HP_CHECK(eng.stats().redirects_started >= 2);       // the cap lapsed and the next burst redirected again
    HP_CHECK(d.back().action == Action::REDIRECT);      // and it is still at the decoy at the end
}

// The cap hands the source back to the unbanned rules for a moment: attempts after it are
// counted again from zero, so up to (threshold - 1) of them are decided WATCH, not REDIRECT.
// A gateway that routes WATCH to the real service would let those through. Known gap.
HP_TEST(brute_force_after_the_cap_has_a_short_watch_gap_known_limit) {
    Engine eng(test_cfg());
    redirect_scanner(eng);
    std::vector<Event> evs;
    for (int i = 0; i < 150; ++i) evs.push_back(mk_auth((1 + 2 * i) * S, kScanner));  // to t = 299 s
    run_events(eng, evs);
    const auto after = run_events(eng, {mk_auth(301 * S, kScanner)});
    HP_CHECK(after.back().action == Action::WATCH);  // lapsed, leftover score, no burst yet
}

HP_TEST(brute_force_without_a_strike_is_a_first_offence_for_other_rules) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (int i = 0; i < 5; ++i) evs.push_back(mk_auth(i * 10000ull, kBenign));
    HP_CHECK(run_events(eng, evs).back().action == Action::REDIRECT);  // ban until ~60 s, no strike
    // after the ban: a trap hit would be BLOCK for a source with a strike, but this one has none
    const Decision d = run_events(eng, {mk_event(70 * S, kBenign, 2222)}).back();
    HP_CHECK(d.action == Action::REDIRECT && d.reason == Reason::TRAP_HIT);
    HP_CHECK_EQ(eng.stats().blocks_started, 0u);
}

HP_TEST(brute_force_plus_another_rule_on_a_repeat_offender_still_blocks) {
    Engine eng(test_cfg());
    run_events(eng, {mk_event(0, kScanner, 2222)});        // REDIRECT, strike 1, until 60 s
    std::vector<Event> evs;
    for (int i = 0; i < 4; ++i) evs.push_back(mk_auth(70 * S + i * 10000ull, kScanner));  // lapsed: counted, no burst yet
    for (const Decision& d : run_events(eng, evs)) HP_CHECK(d.action != Action::BLOCK);
    // the 5th attempt also carries a NULL-scan hint: BAD_FLAGS fires too, so it is not brute force alone
    Event e = mk_auth(70 * S + 40000, kScanner);
    e.hint = ScanHint::NULL_SCAN;
    const Decision d = run_events(eng, {e}).back();
    HP_CHECK(d.action == Action::BLOCK);
}

HP_TEST(failed_decoy_login_to_a_trap_port_is_not_a_trap_hit) {
    Engine eng(test_cfg());                                // 2222 is a trap port
    run_events(eng, {mk_event(0, kScanner, 2222)});        // ban until 60 s, strike 1
    // after the lapse a decoy login whose dport is a trap port: a TRAP_HIT would score 60 and BLOCK
    const Decision d = run_events(eng, {mk_auth(100 * S, kScanner, 2222)}).back();
    HP_CHECK(d.action == Action::WATCH);                   // leftover score only
    HP_CHECK_EQ(eng.stats().redirects_started, 1u);
    HP_CHECK_EQ(eng.stats().blocks_started, 0u);
}

HP_TEST(decoy_login_hint_does_not_make_it_a_probe) {
    std::vector<Event> evs;  // 20 distinct ports, each carrying a SYN_ONLY hint, but kind AUTH_ATTEMPT
    EngineConfig c = test_cfg();
    c.bruteforce_attempts = 1000;
    Engine e2(c);
    for (int i = 0; i < 20; ++i)
        evs.push_back(mk_event(i * 1000ull, kBenign, static_cast<std::uint16_t>(9000 + i), EventKind::AUTH_ATTEMPT,
                               ScanHint::SYN_ONLY));
    for (const Decision& d : run_events(e2, evs)) HP_CHECK(d.action == Action::ALLOW);  // no sweep
}

HP_TEST(brute_force_by_an_unbanned_source_scores_and_needs_the_threshold) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (int i = 0; i < 4; ++i) evs.push_back(mk_auth(i * 10000ull, kBenign));  // 4 < 5
    for (const Decision& d : run_events(eng, evs)) HP_CHECK(d.action == Action::ALLOW);
    const Decision d5 = run_events(eng, {mk_auth(40000, kBenign)}).back();      // the 5th
    HP_CHECK(d5.action == Action::REDIRECT && d5.reason == Reason::BRUTE_FORCE);  // 60 points: cannot be spoofed
    HP_CHECK_EQ(eng.stats().ban_extensions, 0u);  // nothing to extend: it was not banned
}

HP_TEST(brute_force_threshold_is_configurable) {
    Config c;
    c.parse("core.bruteforce_attempts = 3\ncore.bruteforce_max_ban_s = 120\n");
    const EngineConfig e = EngineConfig::from_config(c);
    HP_CHECK_EQ(e.bruteforce_attempts, 3u);
    HP_CHECK_EQ(e.bruteforce_max_ban_us, 120 * S);
    HP_CHECK_EQ(EngineConfig::from_config(Config()).bruteforce_max_ban_us, 300 * S);  // default 5 x ban_s
    HP_CHECK_EQ(EngineConfig::from_config(Config()).points_brute, 60.0);
}

// KNOWN LIMIT, pinned (immediate-mode false positive from the limits list): every
// connection counts as a probe, so a normal client that touches 10 distinct ports within
// 10 s is WATCHed. Resolved mode (Split B) avoids it at the cost of late detection.
HP_TEST(benign_client_touching_ten_ports_in_ten_seconds_is_watched_known_limit) {
    Engine eng(test_cfg());
    std::vector<Event> evs;
    for (std::uint16_t i = 0; i < 10; ++i) evs.push_back(mk_event(i * S / 2, kBenign, static_cast<std::uint16_t>(8000 + i)));
    const auto d = run_events(eng, evs);
    for (std::size_t i = 0; i + 1 < d.size(); ++i) HP_CHECK(d[i].action == Action::ALLOW);
    HP_CHECK(d.back().action == Action::WATCH && d.back().reason == Reason::PORT_SWEEP);
}

// An evicted source that comes back is a NEW SourceState. A leftover heap entry from its
// previous life must not be mistaken for a ban extension and re-armed (that would leave a
// duplicate entry and break "one heap entry per live ban").
HP_TEST(evicted_and_reborn_source_does_not_duplicate_heap_entries) {
    EngineConfig c = test_cfg();
    c.max_tracked_sources = 2;
    Engine eng(c);
    const Ipv4 A = make_ipv4(10, 0, 0, 21), B = make_ipv4(10, 0, 0, 22), C = make_ipv4(10, 0, 0, 23);
    run_events(eng, {mk_event(0, A, 2222), mk_event(1 * S, B, 2222)});  // two bans fill the table
    run_events(eng, {mk_event(2 * S, C, 2222)});                         // every source banned: oldest ban (A) evicted
    run_events(eng, {mk_event(3 * S, A, 2222)});                         // A returns, new state, new ban until 63 s; B evicted
    HP_CHECK_EQ(eng.stats().banned_evicted, 2u);
    eng.tick(61 * S + S / 2);  // A's OLD entry (60 s) and B's stale entry (61 s) have surfaced
    HP_CHECK_EQ(eng.pending_expiries(), 2u);  // one entry per live ban (C at 62 s, A at 63 s)
}

// ---- last_eval(): the debugging trace hp_app --explain writes --------------------------------------

HP_TEST(eval_trace_explains_a_sweep_step_by_step) {
    Engine eng(test_cfg());
    for (std::uint16_t p = 1; p <= 20; ++p) {
        const Decision d = eng.on_event(mk_event(p * S / 10, kScanner, p));
        const EvalTrace& t = eng.last_eval();
        HP_CHECK(t.path == EvalTrace::Path::RULES);
        HP_CHECK(t.probe);
        HP_CHECK_EQ(t.syn_in_window, -1);   // CONN_OPEN carries no SYN hint: the rule did not run
        HP_CHECK_EQ(t.auth_in_window, -1);
        // The sweep list is cleared when the rule fires at port 10, so it counts 1..10 twice.
        HP_CHECK_EQ(t.ports_in_window, static_cast<std::int32_t>(p <= 10 ? p : p - 10));
        HP_CHECK_EQ(t.fired_rule(Reason::PORT_SWEEP), p == 10 || p == 20);
        HP_CHECK_EQ(static_cast<std::uint16_t>(t.score_after), d.score);  // the trace matches the decision
        if (p == 20) {
            HP_CHECK(d.action == Action::REDIRECT);
            HP_CHECK_EQ(t.ban_until, d.expires);
            HP_CHECK(t.score_before < t.score_after);
        }
    }
    // While banned, nothing is evaluated: the trace says so instead of inventing rule counts.
    eng.on_event(mk_event(3 * S, kScanner, 99));
    HP_CHECK(eng.last_eval().path == EvalTrace::Path::STICKY);
    HP_CHECK_EQ(eng.last_eval().ports_in_window, -1);
    HP_CHECK_EQ(eng.last_eval().fired, 0);
}

HP_TEST(eval_trace_names_the_escalation_cap) {
    Engine eng(test_cfg());
    // A sweep leaves about 40 points (WATCH); a trap hit then adds 60. That is past the BLOCK
    // threshold, but a first offence never BLOCKs, and the trace says why the action is lower.
    for (std::uint16_t p = 1; p <= 10; ++p) eng.on_event(mk_event(p * S / 10, kScanner, p));
    HP_CHECK(eng.last_eval().fired_rule(Reason::PORT_SWEEP));
    const Decision d = eng.on_event(mk_event(S + S / 10, kScanner, 2222));
    const EvalTrace& t = eng.last_eval();
    HP_CHECK(t.fired_rule(Reason::TRAP_HIT));
    HP_CHECK(!t.fired_rule(Reason::PORT_SWEEP));  // rules stop once this event reached REDIRECT
    HP_CHECK(t.score_after >= test_cfg().score_block);
    HP_CHECK(t.cap == EvalTrace::Cap::FIRST_OFFENCE_BLOCK);
    HP_CHECK(d.action == Action::REDIRECT);
    HP_CHECK_EQ(t.strikes, 1);  // the REDIRECT ban this event started is the first strike

    // Five failed logins from a clean source: the fifth fires, and brute force alone stops at REDIRECT.
    Engine b(test_cfg());
    for (int i = 1; i <= 5; ++i) {
        b.on_event(mk_auth(i * S, kBenign));
        HP_CHECK_EQ(b.last_eval().auth_in_window, i);
        HP_CHECK_EQ(b.last_eval().fired_rule(Reason::BRUTE_FORCE), i == 5);
        HP_CHECK(!b.last_eval().probe);  // a login is not a probe
    }
}

HP_TEST(eval_trace_marks_acl_decisions) {
    EngineConfig c = test_cfg();
    c.acl_allow = {AclEntry{make_ipv4(10, 0, 0, 0).v, 24}};
    Engine eng(c);
    eng.on_event(mk_event(S, kScanner, 2222));
    HP_CHECK(eng.last_eval().path == EvalTrace::Path::ACL);
    HP_CHECK_EQ(eng.last_eval().fired, 0);
}

HP_TEST_MAIN()
