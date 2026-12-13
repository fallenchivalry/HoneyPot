// The NAT table on its own: entries, idle detection and sticky decisions.
#include "common/hp_test.h"
#include "nat/nat_table.h"

using namespace hp;
using namespace hp::gw;

static NatEntry entry(Ipv4 c, std::uint16_t cport, std::uint16_t dport, TimeUs now) {
    NatEntry e;
    e.client = c;
    e.client_port = cport;
    e.dport = dport;
    e.created = now;
    e.last_seen = now;
    return e;
}

HP_TEST(add_find_touch_remove) {
    NatTable t;
    const Ipv4 c = make_ipv4(127, 0, 0, 2);
    t.add(entry(c, 40000, 8080, 100));
    HP_CHECK_EQ(t.size(), static_cast<std::size_t>(1));

    const std::uint64_t k = NatTable::key(c, 40000, 8080);
    HP_CHECK(t.find(k) != nullptr);
    t.touch(k, 500, 10, 20);
    t.touch(k, 600, 1, 2);
    HP_CHECK_EQ(t.find(k)->bytes_in, static_cast<std::uint64_t>(11));
    HP_CHECK_EQ(t.find(k)->bytes_out, static_cast<std::uint64_t>(22));
    HP_CHECK_EQ(t.find(k)->last_seen, static_cast<TimeUs>(600));

    t.remove(k);
    HP_CHECK(t.find(k) == nullptr);
    HP_CHECK_EQ(t.size(), static_cast<std::size_t>(0));
}

HP_TEST(same_client_port_to_two_destination_ports_is_two_entries) {
    NatTable t;
    const Ipv4 c = make_ipv4(127, 0, 0, 2);
    t.add(entry(c, 40000, 8080, 0));
    t.add(entry(c, 40000, 2222, 0));
    HP_CHECK_EQ(t.size(), static_cast<std::size_t>(2));
}

HP_TEST(idle_entries_are_found_after_the_timeout) {
    NatTable t;
    const Ipv4 a = make_ipv4(127, 0, 0, 2);
    const Ipv4 b = make_ipv4(127, 0, 0, 3);
    t.add(entry(a, 1, 80, 0));
    t.add(entry(b, 2, 80, 0));
    t.touch(NatTable::key(b, 2, 80), 25 * kUsPerSec, 0, 0);  // b stays active

    const std::vector<std::uint64_t> idle = t.find_idle(40 * kUsPerSec, 30 * kUsPerSec);
    HP_CHECK_EQ(idle.size(), static_cast<std::size_t>(1));
    HP_CHECK_EQ(idle[0], NatTable::key(a, 1, 80));
    HP_CHECK(t.find_idle(10 * kUsPerSec, 30 * kUsPerSec).empty());
}

static Decision decision(Ipv4 src, Action a, TimeUs expires) {
    Decision d;
    d.src = src;
    d.action = a;
    d.expires = expires;
    return d;
}

HP_TEST(sticky_decision_lasts_until_its_expiry) {
    NatTable t;
    const Ipv4 s = make_ipv4(127, 0, 0, 2);
    t.remember(decision(s, Action::REDIRECT, 60 * kUsPerSec), 1 * kUsPerSec);

    Decision out;
    HP_CHECK(t.sticky(s, 30 * kUsPerSec, out));
    HP_CHECK(out.action == Action::REDIRECT);
    HP_CHECK(!t.sticky(s, 60 * kUsPerSec, out));  // expired exactly now
    HP_CHECK_EQ(t.sticky_count(), static_cast<std::size_t>(0));
}

HP_TEST(only_redirect_and_block_with_an_expiry_are_remembered) {
    NatTable t;
    const Ipv4 s = make_ipv4(127, 0, 0, 2);
    Decision out;
    t.remember(decision(s, Action::WATCH, 60 * kUsPerSec), 0);
    HP_CHECK(!t.sticky(s, 1, out));
    t.remember(decision(s, Action::BLOCK, 0), 0);  // static blocklist: expires == 0, the detector repeats it itself
    HP_CHECK(!t.sticky(s, 1, out));
    t.remember(decision(s, Action::BLOCK, 600 * kUsPerSec), 0);
    HP_CHECK(t.sticky(s, 1, out));
    HP_CHECK(out.action == Action::BLOCK);
}

HP_TEST(a_later_allow_clears_the_sticky_decision) {
    NatTable t;
    const Ipv4 s = make_ipv4(127, 0, 0, 2);
    Decision out;
    t.remember(decision(s, Action::REDIRECT, 60 * kUsPerSec), 0);
    t.remember(decision(s, Action::ALLOW, 0), 5);
    HP_CHECK(!t.sticky(s, 6, out));
}

HP_TEST(forget_expired_cleans_the_table) {
    NatTable t;
    t.remember(decision(make_ipv4(127, 0, 0, 2), Action::REDIRECT, 10), 0);
    t.remember(decision(make_ipv4(127, 0, 0, 3), Action::REDIRECT, 100), 0);
    t.forget_expired(50);
    HP_CHECK_EQ(t.sticky_count(), static_cast<std::size_t>(1));
}

HP_TEST_MAIN()
