#include <algorithm>
#include <functional>
#include <random>
#include <string>
#include <vector>

#include "common/hp_test.h"
#include "common/mocks/scripted_source.h"
#include "common/mocks/sinks.h"
#include "ds/top_n.h"
#include "engine/top_report.h"

using namespace hp;
using core::TopN;

namespace {
const Ipv4 kA = make_ipv4(10, 0, 0, 1), kB = make_ipv4(10, 0, 0, 2), kC = make_ipv4(10, 0, 0, 3);
const Ipv4 kServer = make_ipv4(10, 0, 0, 100);
constexpr TimeUs S = kUsPerSec;

core::EngineConfig config() {
    core::EngineConfig c;
    c.trap_ports = {8000};
    return c;
}
Event trap(TimeUs t, Ipv4 src) { return make_syn(t, src, kServer, 40000, 8000); }
Event fin(TimeUs t, Ipv4 src) {
    Event e = make_syn(t, src, kServer, 40000, 80);
    e.hint = ScanHint::FIN;
    return e;
}
}  // namespace

HP_TEST(top_n_matches_a_full_sort) {
    std::mt19937 rng(7);
    for (int round = 0; round < 500; ++round) {
        const std::size_t n = rng() % 12, k = rng() % 60;
        TopN<int, std::greater<int>> top(n);
        std::vector<int> all;
        for (std::size_t i = 0; i < k; ++i) {
            all.push_back(static_cast<int>(rng() % 20));  // many ties
            top.offer(all.back());
        }
        std::sort(all.begin(), all.end(), std::greater<int>());
        all.resize(std::min(n, all.size()));
        HP_CHECK(top.sorted() == all);
        HP_CHECK(top.sorted() == all);  // reading does not consume
    }
}

HP_TEST(ranks_by_score_then_address_and_limits_to_n) {
    core::Engine e(config());
    e.on_event(fin(1 * S, kC));   // 40, WATCH
    e.on_event(trap(1 * S, kB));  // 60, REDIRECT
    e.on_event(trap(1 * S, kA));  // 60, REDIRECT
    e.on_event(make_conn_open(1 * S, make_ipv4(10, 0, 0, 9), kServer, 5, 8080));  // clean: not listed
    const auto all = core::top_sources(e, 1 * S, 10);
    HP_CHECK_EQ(all.size(), 3u);
    HP_CHECK(all[0].src == kA && all[1].src == kB && all[2].src == kC);
    HP_CHECK(all[0].action == Action::REDIRECT && all[2].action == Action::WATCH);
    HP_CHECK_EQ(core::top_sources(e, 1 * S, 2).size(), 2u);
    HP_CHECK(core::top_sources(e, 1 * S, 0).empty());
}

HP_TEST(score_is_frozen_during_a_ban_then_decays) {
    core::Engine e(config());
    e.on_event(trap(0, kA));  // ban until 60 s
    HP_CHECK_EQ(core::top_sources(e, 59 * S, 1)[0].score, 60.0);
    const auto later = core::top_sources(e, 80 * S, 1);  // 20 s after the ban, 0.5 points/s
    HP_CHECK_EQ(later[0].score, 50.0);
    HP_CHECK(later[0].action == Action::WATCH);
    HP_CHECK(core::top_sources(e, 200 * S, 1).empty());  // fully decayed
}

HP_TEST(asking_for_a_report_changes_nothing) {
    core::Engine a(config()), b(config());
    for (core::Engine* e : {&a, &b}) e->on_event(trap(0, kA));
    core::top_sources(b, 500 * S, 5);  // far in the future: would expire everything if it mutated
    const Decision x = a.on_event(trap(70 * S, kA)), y = b.on_event(trap(70 * S, kA));
    HP_CHECK(x.action == y.action && x.score == y.score && x.expires == y.expires);
}

HP_TEST(disabled_by_default_and_record_format) {
    Config cfg;
    HP_CHECK_EQ(core::top_n_from_config(cfg), 0u);
    cfg.parse("core.top_n = 1000\n");
    HP_CHECK_EQ(core::top_n_from_config(cfg), core::kMaxTopN);

    core::Engine e(config());
    VectorSink sink;
    e.on_event(trap(0, kA));
    core::write_top(e, sink, 1 * S, 0);
    HP_CHECK(sink.records.empty());
    core::write_top(e, sink, 1 * S, 5);
    HP_CHECK_EQ(sink.records.size(), 1u);
    HP_CHECK_EQ(sink.records[0].to_json(),
                std::string("{\"t\":1000000,\"type\":\"top\",\"n\":1,\"src1\":\"10.0.0.1\",\"score1\":60,"
                            "\"action1\":\"REDIRECT\"}"));
}

HP_TEST_MAIN()
