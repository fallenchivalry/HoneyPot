#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <queue>
#include <vector>
#include <random>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <unordered_map>

#include "common/hp_test.h"
#include "core.h"
#include "ds/hash_table.h"
#include "ds/linear_acl.h"
#include "ds/lru.h"
#include "ds/min_heap.h"
#include "ds/ring_buffer.h"
#include "ds/prefix_trie.h"
#include "ds/sliding_window.h"
#include "engine/source_table.h"

HP_TEST(core_scaffold_links) { HP_CHECK(std::string(hp::core::version()).size() > 0); }


// ---- RingBuffer -----------------------------------------------------------
using hp::core::RingBuffer;

HP_TEST(ring_starts_empty) {
    RingBuffer<int> r(3);
    HP_CHECK(r.empty());
    HP_CHECK(!r.full());
    HP_CHECK_EQ(r.size(), 0u);
    HP_CHECK_EQ(r.capacity(), 3u);
}

HP_TEST(ring_fifo_order) {
    RingBuffer<int> r(4);
    r.push_back(1);
    r.push_back(2);
    r.push_back(3);
    HP_CHECK_EQ(r.front(), 1);
    HP_CHECK_EQ(r.back(), 3);
    HP_CHECK_EQ(r[1], 2);
    r.pop_front();
    HP_CHECK_EQ(r.front(), 2);
    HP_CHECK_EQ(r.size(), 2u);
}

HP_TEST(ring_overwrites_oldest_when_full) {
    RingBuffer<int> r(3);
    HP_CHECK(!r.push_back(1));
    HP_CHECK(!r.push_back(2));
    HP_CHECK(!r.push_back(3));
    HP_CHECK(r.full());
    HP_CHECK(r.push_back(4));  // overwrote 1
    HP_CHECK_EQ(r.size(), 3u);
    HP_CHECK_EQ(r[0], 2);
    HP_CHECK_EQ(r[1], 3);
    HP_CHECK_EQ(r[2], 4);
}

HP_TEST(ring_wraps_around_after_pops) {
    RingBuffer<int> r(3);
    for (int i = 0; i < 3; ++i) r.push_back(i);
    r.pop_front();
    r.pop_front();
    r.push_back(10);
    r.push_back(11);  // physically wraps
    HP_CHECK_EQ(r.size(), 3u);
    HP_CHECK_EQ(r[0], 2);
    HP_CHECK_EQ(r[1], 10);
    HP_CHECK_EQ(r[2], 11);
}

HP_TEST(ring_clear_and_errors) {
    RingBuffer<int> r(2);
    r.push_back(1);
    r.clear();
    HP_CHECK(r.empty());
    bool threw = false;
    try { r.front(); } catch (const std::out_of_range&) { threw = true; }
    HP_CHECK(threw);
    threw = false;
    try { r.pop_front(); } catch (const std::out_of_range&) { threw = true; }
    HP_CHECK(threw);
    threw = false;
    try { r[0]; } catch (const std::out_of_range&) { threw = true; }
    HP_CHECK(threw);
    threw = false;
    try { RingBuffer<int> bad(0); } catch (const std::invalid_argument&) { threw = true; }
    HP_CHECK(threw);
}

// Randomized differential test against a std::deque model with the same
// "drop oldest when full" rule.
HP_TEST(ring_matches_deque_model) {
    std::mt19937 rng(12345);
    for (std::size_t cap : {1u, 2u, 5u, 16u}) {
        RingBuffer<std::uint64_t> r(cap);
        std::deque<std::uint64_t> model;
        for (int step = 0; step < 20000; ++step) {
            if (rng() % 3 != 0) {
                const std::uint64_t v = rng();
                const bool expect_overwrite = model.size() == cap;
                if (expect_overwrite) model.pop_front();
                model.push_back(v);
                HP_CHECK_EQ(r.push_back(v), expect_overwrite);
            } else if (!model.empty()) {
                model.pop_front();
                r.pop_front();
            }
            HP_CHECK_EQ(r.size(), model.size());
            if (!model.empty()) {
                HP_CHECK_EQ(r.front(), model.front());
                HP_CHECK_EQ(r.back(), model.back());
                HP_CHECK_EQ(r[model.size() / 2], model[model.size() / 2]);
            }
        }
    }
}

// ---- MinHeap --------------------------------------------------------------
using hp::core::MinHeap;

HP_TEST(heap_orders_ascending) {
    MinHeap<int> h;
    for (int v : {5, 1, 9, 3, 7, 3, 0}) h.push(v);
    HP_CHECK_EQ(h.size(), 7u);
    std::vector<int> out;
    while (!h.empty()) {
        out.push_back(h.top());
        h.pop();
    }
    HP_CHECK((out == std::vector<int>{0, 1, 3, 3, 5, 7, 9}));
}

HP_TEST(heap_custom_comparator_is_max_heap) {
    MinHeap<int, std::greater<int>> h;
    for (int v : {2, 8, 4}) h.push(v);
    HP_CHECK_EQ(h.top(), 8);
}

HP_TEST(heap_empty_errors) {
    MinHeap<int> h;
    bool threw = false;
    try { h.top(); } catch (const std::out_of_range&) { threw = true; }
    HP_CHECK(threw);
    threw = false;
    try { h.pop(); } catch (const std::out_of_range&) { threw = true; }
    HP_CHECK(threw);
}

HP_TEST(heap_matches_priority_queue) {
    std::mt19937 rng(777);
    MinHeap<std::uint32_t> h;
    std::priority_queue<std::uint32_t, std::vector<std::uint32_t>, std::greater<std::uint32_t>> m;
    for (int step = 0; step < 50000; ++step) {
        if (m.empty() || rng() % 5 < 3) {
            const std::uint32_t v = rng() % 1000;  // many duplicates
            h.push(v);
            m.push(v);
        } else {
            HP_CHECK_EQ(h.top(), m.top());
            h.pop();
            m.pop();
        }
        HP_CHECK_EQ(h.size(), m.size());
    }
}

// The lazy-deletion pattern the engine will use: re-banning a source pushes a
// new entry instead of editing the old one; stale entries are skipped on pop.
HP_TEST(heap_lazy_deletion_pattern) {
    struct Entry {
        hp::TimeUs when;
        std::uint32_t src;
        std::uint32_t gen;
        bool operator<(const Entry& o) const { return when < o.when; }
    };
    MinHeap<Entry> h;
    std::map<std::uint32_t, std::uint32_t> current_gen;  // src -> latest generation
    auto ban = [&](std::uint32_t src, hp::TimeUs until) {
        const std::uint32_t g = ++current_gen[src];
        h.push(Entry{until, src, g});
    };
    ban(1, 100);
    ban(2, 150);
    ban(1, 300);  // extends source 1; the (100, gen 1) entry is now stale
    std::vector<std::uint32_t> expired;
    const hp::TimeUs now = 200;
    while (!h.empty() && h.top().when <= now) {
        const Entry e = h.top();
        h.pop();
        if (e.gen != current_gen[e.src]) continue;  // stale: skip
        expired.push_back(e.src);
    }
    HP_CHECK_EQ(expired.size(), 1u);
    HP_CHECK_EQ(expired[0], 2u);  // source 1 was extended, so it is NOT expired
    HP_CHECK_EQ(h.size(), 1u);    // only (300, src 1) remains
}

// ---- SlidingWindowCounter --------------------------------------------------
using hp::core::SlidingWindowCounter;

HP_TEST(window_counts_inside_window) {
    SlidingWindowCounter w(10, 100);  // 10 us window
    w.add(0);
    w.add(3);
    w.add(9);
    HP_CHECK_EQ(w.count(9), 3u);
    HP_CHECK_EQ(w.count(10), 2u);  // event at 0 leaves exactly when now == ts + window
    HP_CHECK_EQ(w.count(13), 1u);
    HP_CHECK_EQ(w.count(19), 0u);
    HP_CHECK(w.empty());
}

HP_TEST(window_saturates_at_capacity) {
    SlidingWindowCounter w(1000, 4);
    for (hp::TimeUs t = 0; t < 10; ++t) w.add(t);
    HP_CHECK_EQ(w.count(10), 4u);  // bounded memory: oldest overwritten
}

HP_TEST(window_matches_brute_force) {
    std::mt19937 rng(2026);
    const hp::TimeUs window = 50;
    SlidingWindowCounter w(window, 100000);
    std::vector<hp::TimeUs> all;
    hp::TimeUs now = 0;
    for (int step = 0; step < 20000; ++step) {
        now += rng() % 7;  // non-decreasing, with repeated timestamps
        if (rng() % 2) {
            w.add(now);
            all.push_back(now);
        }
        std::size_t expect = 0;
        for (hp::TimeUs t : all)
            if (t + window > now) ++expect;
        HP_CHECK_EQ(w.count(now), expect);
    }
}

// ---- HashTable (chaining + open addressing) ---------------------------------
using hp::core::ChainedHashTable;
using hp::core::HashMode;
using hp::core::OpenAddressingHashTable;

struct ConstantHash {  // worst case: every key collides
    std::size_t operator()(std::uint32_t) const { return 42; }
};

template <typename Table>
void table_basic() {
    Table t;
    HP_CHECK(t.empty());
    HP_CHECK(t.find(1) == nullptr);
    HP_CHECK(!t.erase(1));
    HP_CHECK(t.insert_or_assign(1, 10));
    HP_CHECK(t.insert_or_assign(2, 20));
    HP_CHECK(!t.insert_or_assign(1, 11));  // overwrite, not a new key
    HP_CHECK_EQ(t.size(), 2u);
    HP_CHECK(t.find(1) != nullptr);
    HP_CHECK_EQ(*t.find(1), 11u);
    HP_CHECK(t.contains(2));
    HP_CHECK(t.erase(1));
    HP_CHECK(!t.contains(1));
    HP_CHECK_EQ(t.size(), 1u);
    t.clear();
    HP_CHECK(t.empty());
    HP_CHECK(!t.contains(2));
}

// Randomized differential test against std::unordered_map, with a small key
// range so keys are inserted, overwritten and erased many times.
template <typename Table>
void table_differential(std::uint32_t key_range, int steps, std::uint32_t seed) {
    std::mt19937 rng(seed);
    Table t;
    std::unordered_map<std::uint32_t, std::uint32_t> m;
    for (int step = 0; step < steps; ++step) {
        const std::uint32_t k = rng() % key_range;
        switch (rng() % 3) {
            case 0: {
                const std::uint32_t v = rng();
                const bool fresh = m.find(k) == m.end();
                m[k] = v;
                HP_CHECK_EQ(t.insert_or_assign(k, v), fresh);
                break;
            }
            case 1:
                HP_CHECK_EQ(t.erase(k), m.erase(k) == 1);
                break;
            default: {
                auto it = m.find(k);
                const std::uint32_t* p = t.find(k);
                HP_CHECK_EQ(p != nullptr, it != m.end());
                if (p != nullptr && it != m.end()) HP_CHECK_EQ(*p, it->second);
            }
        }
        HP_CHECK_EQ(t.size(), m.size());
    }
    // Full-content check via for_each: same count and same checksum.
    std::uint64_t sum = 0, expect = 0;
    std::size_t n = 0;
    t.for_each([&](const std::uint32_t& k, std::uint32_t& v) {
        sum += k * 1000003ull + v;
        ++n;
    });
    for (const auto& kv : m) expect += kv.first * 1000003ull + kv.second;
    HP_CHECK_EQ(n, m.size());
    HP_CHECK_EQ(sum, expect);
}

// Many strided IPv4 keys (every .0 of a /24): checks growth and that mixing
// avoids pathological clustering.
template <typename Table>
void table_ip_growth() {
    Table t;
    const std::uint32_t kN = 20000;
    for (std::uint32_t i = 0; i < kN; ++i) HP_CHECK(t.insert_or_assign(hp::Ipv4{i * 256u}, i));
    HP_CHECK_EQ(t.size(), static_cast<std::size_t>(kN));
    for (std::uint32_t i = 0; i < kN; ++i) {
        const std::uint32_t* p = t.find(hp::Ipv4{i * 256u});
        HP_CHECK(p != nullptr);
        if (p != nullptr) HP_CHECK_EQ(*p, i);
    }
    for (std::uint32_t i = 0; i < kN; i += 2) HP_CHECK(t.erase(hp::Ipv4{i * 256u}));
    HP_CHECK_EQ(t.size(), static_cast<std::size_t>(kN / 2));
    for (std::uint32_t i = 0; i < kN; ++i)
        HP_CHECK_EQ(t.contains(hp::Ipv4{i * 256u}), i % 2 == 1);
}

using ChainU32 = ChainedHashTable<std::uint32_t, std::uint32_t>;
using OpenU32 = OpenAddressingHashTable<std::uint32_t, std::uint32_t>;
using ChainConst = ChainedHashTable<std::uint32_t, std::uint32_t, ConstantHash>;
using OpenConst = OpenAddressingHashTable<std::uint32_t, std::uint32_t, ConstantHash>;
using StdU32 = hp::core::StdHashTable<std::uint32_t, std::uint32_t>;
using StdConst = hp::core::StdHashTable<std::uint32_t, std::uint32_t, ConstantHash>;
using StdIp = hp::core::StdHashTable<hp::Ipv4, std::uint32_t, hp::Ipv4Hash>;
using ChainIp = ChainedHashTable<hp::Ipv4, std::uint32_t, hp::Ipv4Hash>;
using OpenIp = OpenAddressingHashTable<hp::Ipv4, std::uint32_t, hp::Ipv4Hash>;

HP_TEST(hash_chaining_basic) { table_basic<ChainU32>(); }
HP_TEST(hash_open_basic) { table_basic<OpenU32>(); }
HP_TEST(hash_chaining_differential) { table_differential<ChainU32>(300, 100000, 1); }
HP_TEST(hash_open_differential) { table_differential<OpenU32>(300, 100000, 2); }
HP_TEST(hash_chaining_differential_all_collide) { table_differential<ChainConst>(64, 20000, 3); }
HP_TEST(hash_open_differential_all_collide) { table_differential<OpenConst>(64, 20000, 4); }
HP_TEST(hash_chaining_differential_large) { table_differential<ChainU32>(50000, 150000, 5); }
HP_TEST(hash_open_differential_large) { table_differential<OpenU32>(50000, 150000, 6); }
HP_TEST(hash_std_basic) { table_basic<StdU32>(); }
HP_TEST(hash_std_differential) { table_differential<StdU32>(300, 100000, 7); }
HP_TEST(hash_std_differential_all_collide) { table_differential<StdConst>(64, 20000, 8); }
HP_TEST(hash_std_ip_growth) { table_ip_growth<StdIp>(); }
HP_TEST(hash_chaining_ip_growth) { table_ip_growth<ChainIp>(); }
HP_TEST(hash_open_ip_growth) { table_ip_growth<OpenIp>(); }

HP_TEST(hash_open_load_factor_capped) {
    OpenU32 t;
    for (std::uint32_t i = 0; i < 5000; ++i) t.insert_or_assign(i, i);
    HP_CHECK(t.load_factor() <= 0.7 + 1e-9);
    HP_CHECK(t.max_run_length() < 200);  // sanity: no giant cluster with sequential keys
}

HP_TEST(hash_chaining_load_factor_capped) {
    ChainU32 t;
    for (std::uint32_t i = 0; i < 5000; ++i) t.insert_or_assign(i, i);
    HP_CHECK(t.load_factor() <= 1.0 + 1e-9);
    HP_CHECK(t.max_chain_length() < 20);
}

HP_TEST(hash_chaining_is_movable) {
    ChainU32 a;
    for (std::uint32_t i = 0; i < 100; ++i) a.insert_or_assign(i, i * 2);
    ChainU32 b(std::move(a));
    HP_CHECK_EQ(b.size(), 100u);
    HP_CHECK_EQ(*b.find(42), 84u);
    HP_CHECK_EQ(a.size(), 0u);  // moved-from owns nothing
    ChainU32 c;
    c.insert_or_assign(7, 7);
    c = std::move(b);           // assignment frees c's old nodes
    HP_CHECK_EQ(c.size(), 100u);
    HP_CHECK(c.find(7) != nullptr && *c.find(7) == 14u);
    c.insert_or_assign(1000, 1);  // still fully usable after the move
    HP_CHECK_EQ(c.size(), 101u);
}

HP_TEST(hash_table_alias_selects_mode) {
    using Chain = hp::core::HashTable<std::uint32_t, int>;
    using Open = hp::core::HashTable<std::uint32_t, int, std::hash<std::uint32_t>,
                                     HashMode::OpenAddressing>;
    HP_CHECK((std::is_same<Chain, ChainedHashTable<std::uint32_t, int>>::value));
    HP_CHECK((std::is_same<Open, OpenAddressingHashTable<std::uint32_t, int>>::value));
    using Std = hp::core::HashTable<std::uint32_t, int, std::hash<std::uint32_t>, HashMode::Std>;
    HP_CHECK((std::is_same<Std, hp::core::StdHashTable<std::uint32_t, int>>::value));
}

// ---- SourceTable / SourceState ---------------------------------------------
using hp::core::SourceConfig;
using hp::core::SourceState;
using hp::core::SourceTable;

template <HashMode M>
void source_table_basic() {
    SourceConfig cfg;
    cfg.syn_window_us = 10;
    cfg.syn_capacity = 8;
    SourceTable<M> t(cfg);
    const hp::Ipv4 a = hp::make_ipv4(10, 0, 0, 1), b = hp::make_ipv4(10, 0, 0, 2);
    HP_CHECK(t.empty());
    HP_CHECK(t.find(a) == nullptr);

    SourceState& sa = t.get_or_create(a, 100);
    HP_CHECK(sa.src == a);
    HP_CHECK_EQ(sa.first_seen, 100u);
    HP_CHECK_EQ(sa.score, 0.0);
    HP_CHECK_EQ(t.size(), 1u);

    sa.syn.add(100);
    sa.syn.add(101);
    sa.touch(105);
    // Same source again: same state, first_seen untouched, data preserved.
    SourceState& again = t.get_or_create(a, 999);
    HP_CHECK(&again == &sa);
    HP_CHECK_EQ(again.first_seen, 100u);
    HP_CHECK_EQ(again.last_seen, 105u);
    HP_CHECK_EQ(again.syn.count(105), 2u);
    again.touch(50);  // older timestamp must not move last_seen backwards
    HP_CHECK_EQ(again.last_seen, 105u);

    // Sources are independent.
    SourceState& sb = t.get_or_create(b, 200);
    HP_CHECK_EQ(sb.syn.count(200), 0u);
    HP_CHECK_EQ(t.size(), 2u);
    HP_CHECK(t.find(a) == &sa);  // creating b did not move a's state
}

template <HashMode M>
void source_table_erase_recycles_slot() {
    SourceConfig cfg;
    cfg.syn_window_us = 10;
    SourceTable<M> t(cfg);
    const hp::Ipv4 a = hp::make_ipv4(1, 1, 1, 1), b = hp::make_ipv4(2, 2, 2, 2),
                   c = hp::make_ipv4(3, 3, 3, 3);
    t.get_or_create(a, 0).syn.add(0);
    t.get_or_create(b, 0);
    t.get_or_create(a, 0).score = 77;
    HP_CHECK(!t.erase(c));
    HP_CHECK(t.erase(a));
    HP_CHECK(!t.contains(a));
    HP_CHECK_EQ(t.size(), 1u);
    HP_CHECK_EQ(t.slots_allocated(), 2u);

    // A new source reuses a's slot and starts completely clean.
    SourceState& sc = t.get_or_create(c, 500);
    HP_CHECK_EQ(t.slots_allocated(), 2u);
    HP_CHECK(sc.src == c);
    HP_CHECK_EQ(sc.first_seen, 500u);
    HP_CHECK_EQ(sc.score, 0.0);
    HP_CHECK_EQ(sc.syn.count(500), 0u);
    // Re-adding a creates a new state, not the old one.
    HP_CHECK_EQ(t.get_or_create(a, 600).first_seen, 600u);
    HP_CHECK_EQ(t.slots_allocated(), 3u);
}

// Random create/erase against a std::set model, plus per-source data checks.
template <HashMode M>
void source_table_differential() {
    std::mt19937 rng(99);
    SourceConfig cfg;
    cfg.syn_window_us = 1000000;
    SourceTable<M> t(cfg);
    std::map<std::uint32_t, hp::TimeUs> model;  // src -> first_seen
    for (int step = 0; step < 60000; ++step) {
        const hp::Ipv4 ip{static_cast<std::uint32_t>(rng() % 2000u * 256u)};  // strided keys
        const hp::TimeUs now = static_cast<hp::TimeUs>(step);
        if (rng() % 4 == 0) {
            HP_CHECK_EQ(t.erase(ip), model.erase(ip.v) == 1);
        } else {
            SourceState& s = t.get_or_create(ip, now);
            model.emplace(ip.v, now);  // keeps the original first_seen if present
            HP_CHECK_EQ(s.first_seen, model[ip.v]);
            HP_CHECK(s.src == ip);
        }
        HP_CHECK_EQ(t.size(), model.size());
    }
    std::size_t visited = 0;
    t.for_each([&](SourceState& s) {
        ++visited;
        HP_CHECK(model.count(s.src.v) == 1);
    });
    HP_CHECK_EQ(visited, model.size());
    HP_CHECK(t.slots_allocated() >= t.size());
    HP_CHECK(t.approx_bytes() > 0);
}

HP_TEST(source_table_basic_chaining) { source_table_basic<HashMode::Chaining>(); }
HP_TEST(source_table_basic_open) { source_table_basic<HashMode::OpenAddressing>(); }
HP_TEST(source_table_recycle_chaining) { source_table_erase_recycles_slot<HashMode::Chaining>(); }
HP_TEST(source_table_recycle_open) { source_table_erase_recycles_slot<HashMode::OpenAddressing>(); }
HP_TEST(source_table_differential_chaining) { source_table_differential<HashMode::Chaining>(); }
HP_TEST(source_table_differential_open) { source_table_differential<HashMode::OpenAddressing>(); }

// ---- LruList ----------------------------------------------------------------
using hp::core::LruList;

HP_TEST(lru_orders_by_recency) {
    LruList<int, int> l;
    HP_CHECK(l.empty());
    HP_CHECK(l.touch(1, 10));
    HP_CHECK(l.touch(2, 20));
    HP_CHECK(l.touch(3, 30));
    HP_CHECK_EQ(l.oldest_key(), 1);
    HP_CHECK(!l.touch(1, 11));  // refresh: 1 becomes newest, value updated
    HP_CHECK_EQ(l.oldest_key(), 2);
    HP_CHECK_EQ(*l.find(1), 11);
    HP_CHECK_EQ(l.oldest_key(), 2);  // find() does not change recency
    l.pop_oldest();
    HP_CHECK_EQ(l.oldest_key(), 3);
    HP_CHECK(l.erase(3));
    HP_CHECK(!l.erase(3));
    HP_CHECK_EQ(l.oldest_key(), 1);
    HP_CHECK_EQ(l.size(), 1u);
    l.clear();
    HP_CHECK(l.empty());
    bool threw = false;
    try { l.oldest_key(); } catch (const std::out_of_range&) { threw = true; }
    HP_CHECK(threw);
}

// Randomized differential test against a std::list model (front = newest).
HP_TEST(lru_matches_list_model) {
    std::mt19937 rng(31337);
    LruList<std::uint32_t, std::uint32_t> l;
    std::list<std::pair<std::uint32_t, std::uint32_t>> model;
    auto model_find = [&](std::uint32_t k) {
        for (auto it = model.begin(); it != model.end(); ++it)
            if (it->first == k) return it;
        return model.end();
    };
    for (int step = 0; step < 60000; ++step) {
        const std::uint32_t k = static_cast<std::uint32_t>(rng() % 40);
        switch (rng() % 4) {
            case 0:
            case 1: {
                const std::uint32_t v = static_cast<std::uint32_t>(rng());
                auto it = model_find(k);
                const bool fresh = it == model.end();
                if (!fresh) model.erase(it);
                model.emplace_front(k, v);
                HP_CHECK_EQ(l.touch(k, v), fresh);
                break;
            }
            case 2: {
                auto it = model_find(k);
                const bool present = it != model.end();
                if (present) model.erase(it);
                HP_CHECK_EQ(l.erase(k), present);
                break;
            }
            default:
                if (!model.empty()) {
                    model.pop_back();
                    l.pop_oldest();
                }
        }
        HP_CHECK_EQ(l.size(), model.size());
        if (!model.empty()) {
            HP_CHECK_EQ(l.oldest_key(), model.back().first);
            HP_CHECK_EQ(l.oldest_value(), model.back().second);
        }
        const std::uint32_t probe = static_cast<std::uint32_t>(rng() % 40);
        auto it = model_find(probe);
        HP_CHECK_EQ(l.contains(probe), it != model.end());
        if (it != model.end() && l.find(probe) != nullptr) HP_CHECK_EQ(*l.find(probe), it->second);
    }
}

HP_TEST(lru_is_movable) {
    LruList<int, int> a;
    for (int i = 0; i < 20; ++i) a.touch(i, i);
    LruList<int, int> b(std::move(a));
    HP_CHECK_EQ(b.size(), 20u);
    HP_CHECK_EQ(b.oldest_key(), 0);
    LruList<int, int> c;
    c.touch(99, 99);
    c = std::move(b);
    HP_CHECK_EQ(c.size(), 20u);
    HP_CHECK(c.contains(5) && !c.contains(99));
}

// ---- PrefixTrie / LinearPrefixList ------------------------------------------------
using hp::core::LinearPrefixList;
using hp::core::PrefixTrie;

static std::uint32_t ip(unsigned a, unsigned b, unsigned c, unsigned d) { return hp::make_ipv4(a, b, c, d).v; }

template <typename Table>
void prefix_table_basic() {
    Table t;
    HP_CHECK(t.empty());
    HP_CHECK(t.longest_match(ip(10, 1, 2, 3)) == nullptr);
    HP_CHECK(t.insert(ip(10, 0, 0, 0), 8, 1));
    HP_CHECK(t.insert(ip(10, 1, 0, 0), 16, 2));
    HP_CHECK(t.insert(ip(10, 1, 2, 0), 24, 3));
    HP_CHECK_EQ(t.size(), 3u);

    unsigned len = 99;
    const int* v = t.longest_match(ip(10, 1, 2, 9), &len);
    HP_CHECK(v != nullptr && *v == 3 && len == 24u);  // the most specific prefix wins
    v = t.longest_match(ip(10, 1, 9, 9), &len);
    HP_CHECK(v != nullptr && *v == 2 && len == 16u);
    v = t.longest_match(ip(10, 9, 9, 9), &len);
    HP_CHECK(v != nullptr && *v == 1 && len == 8u);
    HP_CHECK(t.longest_match(ip(11, 0, 0, 1)) == nullptr);

    // Host bits are ignored: this is the same rule as 10.1.2.0/24.
    HP_CHECK(!t.insert(ip(10, 1, 2, 77), 24, 33));
    HP_CHECK_EQ(t.size(), 3u);
    HP_CHECK_EQ(*t.longest_match(ip(10, 1, 2, 1)), 33);
    HP_CHECK(t.find_exact(ip(10, 1, 2, 0), 24) != nullptr);
    HP_CHECK(t.find_exact(ip(10, 1, 2, 0), 23) == nullptr);

    // /32 is one host; /0 matches everything but loses to any longer prefix.
    HP_CHECK(t.insert(ip(8, 8, 8, 8), 32, 4));
    HP_CHECK(t.longest_match(ip(8, 8, 8, 8)) != nullptr);
    HP_CHECK(t.longest_match(ip(8, 8, 8, 9)) == nullptr);
    HP_CHECK(t.insert(0, 0, 5));
    HP_CHECK_EQ(*t.longest_match(ip(200, 1, 1, 1), &len), 5);
    HP_CHECK_EQ(len, 0u);
    HP_CHECK_EQ(*t.longest_match(ip(10, 9, 9, 9)), 1);

    // Erase falls back to the next shorter prefix.
    HP_CHECK(t.erase(ip(10, 1, 2, 0), 24));
    HP_CHECK(!t.erase(ip(10, 1, 2, 0), 24));
    HP_CHECK_EQ(*t.longest_match(ip(10, 1, 2, 9)), 2);

    bool threw = false;
    try { t.insert(0, 33, 1); } catch (const std::invalid_argument&) { threw = true; }
    HP_CHECK(threw);
}

HP_TEST(prefix_trie_basic) { prefix_table_basic<PrefixTrie<int>>(); }
HP_TEST(linear_acl_basic) { prefix_table_basic<LinearPrefixList<int>>(); }

HP_TEST(prefix_trie_erase_prunes_and_recycles_nodes) {
    PrefixTrie<int> t;
    HP_CHECK_EQ(t.node_count(), 1u);  // just the root
    t.insert(ip(10, 1, 2, 3), 32, 1);
    HP_CHECK_EQ(t.node_count(), 33u);  // one node per bit plus the root
    HP_CHECK(t.erase(ip(10, 1, 2, 3), 32));
    HP_CHECK_EQ(t.node_count(), 1u);   // the whole branch is gone
    t.insert(ip(10, 1, 2, 3), 32, 2);  // recycled nodes
    HP_CHECK_EQ(t.node_count(), 33u);
    t.insert(ip(10, 1, 2, 4), 32, 3);  // .3 and .4 share the first 29 bits: only 3 new nodes
    HP_CHECK_EQ(t.node_count(), 36u);
    t.clear();
    HP_CHECK(t.empty() && t.node_count() == 1u);
}

// Randomized differential test: the trie must agree with the linear list on every
// lookup, for rules built from a small address pool so prefixes overlap a lot.
HP_TEST(prefix_trie_matches_linear_list) {
    std::mt19937 rng(4242);
    PrefixTrie<std::uint32_t> trie;
    LinearPrefixList<std::uint32_t> lin;
    auto rand_addr = [&]() {
        return ip(static_cast<unsigned>(10 + rng() % 3), static_cast<unsigned>(rng() % 4),
                  static_cast<unsigned>(rng() % 4), static_cast<unsigned>(rng() % 256));
    };
    for (int step = 0; step < 30000; ++step) {
        const std::uint32_t a = rand_addr();
        const unsigned len = static_cast<unsigned>(rng() % 33);
        switch (rng() % 4) {
            case 0:
            case 1: {
                const std::uint32_t v = static_cast<std::uint32_t>(rng());
                HP_CHECK_EQ(trie.insert(a, len, v), lin.insert(a, len, v));
                break;
            }
            case 2:
                HP_CHECK_EQ(trie.erase(a, len), lin.erase(a, len));
                break;
            default: {
                const std::uint32_t q = rand_addr();
                unsigned tl = 100, ll = 200;
                const std::uint32_t* tv = trie.longest_match(q, &tl);
                const std::uint32_t* lv = lin.longest_match(q, &ll);
                HP_CHECK_EQ(tv != nullptr, lv != nullptr);
                if (tv != nullptr && lv != nullptr) {
                    HP_CHECK_EQ(*tv, *lv);
                    HP_CHECK_EQ(tl, ll);
                }
                const std::uint32_t* te = trie.find_exact(a, len);
                const std::uint32_t* le = lin.find_exact(a, len);
                HP_CHECK_EQ(te != nullptr, le != nullptr);
                if (te != nullptr && le != nullptr) HP_CHECK_EQ(*te, *le);
            }
        }
        HP_CHECK_EQ(trie.size(), lin.size());
    }
}

// TODO(A): per-structure unit tests, randomized differential tests against std::
// containers, and engine scenario tests driven by hp::ScriptedSource.

HP_TEST_MAIN()
