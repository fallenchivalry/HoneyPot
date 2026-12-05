// Guards contract v1. If this test fails after someone edits common/, the edit
// changed the contract: get all three members to approve it, then update the
// golden values here in the SAME commit and bump the version in README.
#include <string>

#include "common/config.h"
#include "common/hp_test.h"
#include "common/interfaces.h"
#include "common/mocks/scripted_source.h"
#include "common/mocks/sim_clock.h"
#include "common/mocks/sinks.h"
#include "common/mocks/threshold_detector.h"

using namespace hp;

HP_TEST(enum_values_are_stable) {
    HP_CHECK_EQ(static_cast<int>(Proto::TCP), 6);
    HP_CHECK_EQ(static_cast<int>(Proto::UDP), 17);
    HP_CHECK_EQ(static_cast<int>(Proto::ICMP), 1);
    HP_CHECK_EQ(static_cast<int>(EventKind::PACKET), 0);
    HP_CHECK_EQ(static_cast<int>(EventKind::PAYLOAD_HINT), 4);
    HP_CHECK_EQ(static_cast<int>(ScanHint::SYN_ONLY), 1);
    HP_CHECK_EQ(static_cast<int>(ScanHint::MALFORMED), 9);
    HP_CHECK_EQ(static_cast<int>(Action::ALLOW), 0);
    HP_CHECK_EQ(static_cast<int>(Action::BLOCK), 3);
    HP_CHECK_EQ(static_cast<int>(Reason::NONE), 0);
    HP_CHECK_EQ(static_cast<int>(Reason::ACL_ALLOW), 7);
}

HP_TEST(struct_sizes_are_stable) {
    HP_CHECK_EQ(sizeof(Ipv4), static_cast<std::size_t>(4));
    HP_CHECK_EQ(sizeof(Event), static_cast<std::size_t>(40));
    HP_CHECK_EQ(sizeof(Decision), static_cast<std::size_t>(16));
}

HP_TEST(ipv4_helpers) {
    HP_CHECK_EQ(make_ipv4(10, 0, 0, 5).v, 0x0A000005u);
    HP_CHECK_EQ(to_string(make_ipv4(192, 168, 1, 20)), std::string("192.168.1.20"));
}

HP_TEST(event_log_schema_golden) {
    Event e = make_syn(1000, make_ipv4(10, 0, 0, 5), make_ipv4(10, 0, 0, 1), 40000, 22);
    HP_CHECK_EQ(to_log(e).to_json(),
                std::string("{\"t\":1000,\"type\":\"event\",\"kind\":\"PACKET\",\"src\":\"10.0.0.5\","
                            "\"dst\":\"10.0.0.1\",\"sport\":40000,\"dport\":22,\"proto\":\"TCP\","
                            "\"flags\":2,\"hint\":\"SYN_ONLY\"}"));
}

HP_TEST(decision_log_schema_golden) {
    Decision d;
    d.src = make_ipv4(10, 0, 0, 5);
    d.action = Action::REDIRECT;
    d.reason = Reason::PORT_SWEEP;
    d.score = 80;
    d.expires = 61000000;
    HP_CHECK_EQ(to_log(d, 1000).to_json(),
                std::string("{\"t\":1000,\"type\":\"decision\",\"src\":\"10.0.0.5\","
                            "\"action\":\"REDIRECT\",\"reason\":\"PORT_SWEEP\",\"score\":80,"
                            "\"expires\":61000000}"));
}

HP_TEST(json_escaping) {
    LogRecord r(5, "decoy");
    r.str("detail", "user=\"admin\"\n\\x");
    HP_CHECK_EQ(r.to_json(),
                std::string("{\"t\":5,\"type\":\"decoy\",\"detail\":\"user=\\\"admin\\\"\\n\\\\x\"}"));
}

HP_TEST(config_parsing) {
    Config c;
    c.parse("# comment\n gw.trap_ports = 2222, 2323 ,bad,70000,3306 # trailing\ncore.port_sweep_distinct=12\n"
            "gw.debug = yes\n");
    HP_CHECK(c.has("gw.trap_ports"));
    HP_CHECK_EQ(c.get_ports("gw.trap_ports").size(), static_cast<std::size_t>(3));
    HP_CHECK_EQ(c.get_int("core.port_sweep_distinct", 0), 12LL);
    HP_CHECK(c.get_bool("gw.debug", false));
    HP_CHECK_EQ(c.get_int("missing", 7), 7LL);
}

HP_TEST(sample_config_file_parses) {
    Config c;
    HP_CHECK(c.load(HP_SOURCE_DIR "/config/honeypot.cfg"));
    HP_CHECK(!c.get_ports("gw.trap_ports").empty());
    HP_CHECK(c.get_int("core.port_sweep_distinct", 0) > 0);
}

HP_TEST(sim_clock_and_scripted_source) {
    SimClock clk(10);
    clk.advance(5);
    HP_CHECK_EQ(clk.now(), static_cast<TimeUs>(15));

    ScriptedSource src;
    src.push(make_syn(1, make_ipv4(1, 1, 1, 1), make_ipv4(2, 2, 2, 2), 1, 80));
    src.push(make_syn(2, make_ipv4(1, 1, 1, 1), make_ipv4(2, 2, 2, 2), 2, 81));
    Event e;
    int n = 0;
    while (src.next(e)) ++n;
    HP_CHECK_EQ(n, 2);
    src.rewind();
    HP_CHECK(src.next(e));
}

HP_TEST(threshold_detector_flags_sweep_and_trap) {
    ThresholdDetector det({2222}, 5);
    const Ipv4 scanner = make_ipv4(10, 0, 0, 5);
    const Ipv4 victim = make_ipv4(10, 0, 0, 1);

    Decision last;
    for (std::uint16_t p = 1; p <= 5; ++p) last = det.on_event(make_syn(p * 1000ull, scanner, victim, 40000, p));
    HP_CHECK(last.action == Action::REDIRECT);
    HP_CHECK(last.reason == Reason::PORT_SWEEP);

    const Ipv4 prober = make_ipv4(10, 0, 0, 6);
    HP_CHECK(det.on_event(make_conn_open(1, prober, victim, 41000, 2222)).reason == Reason::TRAP_HIT);

    const Ipv4 benign = make_ipv4(10, 0, 0, 9);
    for (int i = 0; i < 20; ++i)
        HP_CHECK(det.on_event(make_conn_open(100 + i, benign, victim, 50000, 8080)).action == Action::ALLOW);
}

HP_TEST(sinks_work) {
    VectorSink v;
    v.write(LogRecord(1, "stat").num("events", 3));
    HP_CHECK_EQ(v.records.size(), static_cast<std::size_t>(1));
    HP_CHECK(v.records[0].find("events") != nullptr);
    NullSink n;
    n.write(v.records[0]);
}

HP_TEST_MAIN()
