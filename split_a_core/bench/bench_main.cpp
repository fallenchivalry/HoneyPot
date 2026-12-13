// Split A benchmark harness: one command writes the CSVs for the DSA report.
//
//   hp_bench [--out DIR] [--quick] [--reps N] [--only hash|acl|engine|lru] [--diag]
//
// Writes DIR/hash.csv, acl.csv, engine.csv, lru_cap.csv and info.txt. --only runs
// just one of the four (for quick re-runs). --diag prints the raw sizes behind the
// hash tables' byte estimates and exits (no files written).
// Build with optimisation (CMake: -DCMAKE_BUILD_TYPE=Release); the program warns
// otherwise, because debug timings mean nothing. Every row is the MEDIAN of
// --reps repetitions (default 3), each on a freshly built structure.
//
//   hash.csv     chaining / open addressing / std::unordered_map: ns per op and bytes
//                per entry, random and strided (every .0) IPv4 keys
//   acl.csv      prefix trie vs linear list at 10, 100, 1,000, 10,000 rules, for
//                MATCHING and NON-MATCHING lookups separately
//   engine.csv   whole-engine events per second and bytes per tracked source, per hash mode
//   lru_cap.csv  the tracked-source cap: memory plateau and throughput versus unbounded
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "bench/timer.h"
#include "common/types.h"
#include "ds/hash_table.h"
#include "ds/linear_acl.h"
#include "ds/prefix_trie.h"
#include "engine/engine.h"

using namespace hp;
using namespace hp::core;
using hp::bench::Timer;

namespace {

constexpr std::uint32_t kSeed = 20261206;
std::size_t g_sink = 0;  // consumes results so the compiler cannot drop the work

struct Options {
    std::string out = ".";
    bool quick = false;
    int reps = 3;
    std::string only;  // empty = everything
    bool diag = false;
};

double median(std::vector<double> v) {
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}

std::ofstream open_csv(const Options& o, const char* name, const char* header) {
    const std::string path = o.out + "/" + name;
    std::ofstream f(path);
    if (!f) {
        std::fprintf(stderr, "cannot write %s (does the directory exist?)\n", path.c_str());
        std::exit(2);
    }
    f << header << "\n";
    std::fprintf(stderr, "writing %s\n", path.c_str());
    return f;
}

// ---------------------------------------------------------------- hash tables
template <HashMode Mode>
void hash_rows(std::ofstream& csv, const char* name, const char* pattern, std::size_t n,
               const std::vector<Ipv4>& hits, const std::vector<Ipv4>& misses, int reps) {
    std::vector<double> ins, fh, fm, er, bytes;
    for (int r = 0; r < reps; ++r) {
        HashTable<Ipv4, std::uint32_t, Ipv4Hash, Mode> t;
        Timer tm;
        for (std::size_t i = 0; i < n; ++i) t.insert_or_assign(hits[i], static_cast<std::uint32_t>(i));
        ins.push_back(tm.elapsed_ns() / static_cast<double>(n));
        bytes.push_back(static_cast<double>(t.approx_bytes()) / static_cast<double>(n));

        // Query in shuffled order so the access pattern is not cache-friendly by accident.
        std::vector<Ipv4> order_hit(hits.begin(), hits.begin() + static_cast<std::ptrdiff_t>(n));
        std::vector<Ipv4> order_miss(misses.begin(), misses.begin() + static_cast<std::ptrdiff_t>(n));
        std::mt19937 rng(kSeed + static_cast<std::uint32_t>(r));
        std::shuffle(order_hit.begin(), order_hit.end(), rng);
        std::shuffle(order_miss.begin(), order_miss.end(), rng);

        tm.restart();
        for (const Ipv4& k : order_hit) { const std::uint32_t* p = t.find(k); g_sink += p ? *p : 0; }
        fh.push_back(tm.elapsed_ns() / static_cast<double>(n));
        tm.restart();
        for (const Ipv4& k : order_miss) g_sink += t.contains(k) ? 1 : 0;
        fm.push_back(tm.elapsed_ns() / static_cast<double>(n));
        tm.restart();
        for (const Ipv4& k : order_hit) g_sink += t.erase(k) ? 1 : 0;
        er.push_back(tm.elapsed_ns() / static_cast<double>(n));
    }
    const double b = median(bytes);
    char line[256];
    auto row = [&](const char* op, double ns) {
        std::snprintf(line, sizeof line, "%s,%s,%zu,%s,%.1f,%.1f\n", name, pattern, n, op, ns, b);
        csv << line;
    };
    row("insert", median(ins));
    row("find_hit", median(fh));
    row("find_miss", median(fm));
    row("erase", median(er));
}

void bench_hash(const Options& o) {
    std::ofstream csv = open_csv(o, "hash.csv", "structure,pattern,n,op,ns_per_op,bytes_per_entry_est");
    const std::vector<std::size_t> sizes = o.quick ? std::vector<std::size_t>{1000, 10000}
                                                   : std::vector<std::size_t>{1000, 10000, 100000, 1000000};
    for (std::size_t n : sizes) {
        for (int strided = 0; strided < 2; ++strided) {
            std::vector<Ipv4> hits, misses;
            for (std::size_t i = 0; i < n; ++i) {
                if (strided) {  // every .0 of consecutive /24s: the pattern that breaks naive masking
                    hits.push_back(Ipv4{static_cast<std::uint32_t>(i << 8)});
                    misses.push_back(Ipv4{static_cast<std::uint32_t>((i << 8) | 1u)});
                } else {  // distinct pseudo-random keys (odd multiplier is a bijection mod 2^32)
                    hits.push_back(Ipv4{static_cast<std::uint32_t>(i * 2654435761u)});
                    misses.push_back(Ipv4{static_cast<std::uint32_t>((i + n) * 2654435761u)});
                }
            }
            const char* pat = strided ? "strided" : "random";
            hash_rows<HashMode::Chaining>(csv, "chaining", pat, n, hits, misses, o.reps);
            hash_rows<HashMode::OpenAddressing>(csv, "open_addressing", pat, n, hits, misses, o.reps);
            hash_rows<HashMode::Std>(csv, "std_unordered_map", pat, n, hits, misses, o.reps);
        }
    }
}

// ------------------------------------------------------------------------ ACL
template <typename Table>
double lookup_ns(const Table& t, const std::vector<std::uint32_t>& q, std::size_t& checksum) {
    std::size_t sum = 0;
    Timer tm;
    for (std::uint32_t a : q) {
        unsigned len = 0;
        const std::uint8_t* v = t.longest_match(a, &len);
        sum += v ? (len + 1u) : 0u;
    }
    const double ns = tm.elapsed_ns() / static_cast<double>(q.size());
    checksum = sum;
    g_sink += sum;
    return ns;
}

void bench_acl(const Options& o) {
    std::ofstream csv = open_csv(o, "acl.csv", "structure,rules,query,ns_per_lookup,bytes_per_rule");
    std::mt19937 rng(kSeed);
    for (std::size_t want : {10u, 100u, 1000u, 10000u}) {
        PrefixTrie<std::uint8_t> trie;
        LinearPrefixList<std::uint8_t> lin;
        std::vector<std::pair<std::uint32_t, unsigned>> rules;
        while (trie.size() < want) {
            const std::uint32_t a = static_cast<std::uint32_t>(rng());
            const unsigned len = 16 + static_cast<unsigned>(rng() % 13);  // /16 .. /28
            if (trie.insert(a, len, 1)) {
                lin.insert(a, len, 1);
                rules.push_back({a, len});
            }
        }
        // Fewer queries for big linear lists so the run stays short; both structures
        // always see the SAME queries.
        std::size_t nq = std::max<std::size_t>(2000, std::min<std::size_t>(200000, 20000000 / want));
        if (o.quick) nq = std::max<std::size_t>(500, nq / 4);
        std::vector<std::uint32_t> matching, non_matching;
        while (matching.size() < nq) {
            const auto& r = rules[rng() % rules.size()];
            const std::uint32_t host = r.second == 32 ? 0u : (static_cast<std::uint32_t>(rng()) & (0xFFFFFFFFu >> r.second));
            matching.push_back((r.first & (r.second == 0 ? 0u : (0xFFFFFFFFu << (32 - r.second)))) | host);
        }
        while (non_matching.size() < nq) {
            const std::uint32_t a = static_cast<std::uint32_t>(rng());
            if (trie.longest_match(a) == nullptr) non_matching.push_back(a);
        }
        const std::size_t sz = trie.size();
        for (int kind = 0; kind < 2; ++kind) {
            const auto& q = kind == 0 ? matching : non_matching;
            std::vector<double> tn, ln;
            std::size_t ct = 0, cl = 0;
            for (int r = 0; r < o.reps; ++r) {
                tn.push_back(lookup_ns(trie, q, ct));
                ln.push_back(lookup_ns(lin, q, cl));
            }
            if (ct != cl) {  // the two structures must agree, or the comparison is meaningless
                std::fprintf(stderr, "FATAL: trie and linear list disagree (%zu rules)\n", sz);
                std::exit(3);
            }
            char line[200];
            const char* qn = kind == 0 ? "matching" : "non_matching";
            std::snprintf(line, sizeof line, "prefix_trie,%zu,%s,%.1f,%.1f\n", sz, qn, median(tn),
                          static_cast<double>(trie.approx_bytes()) / static_cast<double>(sz));
            csv << line;
            std::snprintf(line, sizeof line, "linear_list,%zu,%s,%.1f,%.1f\n", sz, qn, median(ln),
                          static_cast<double>(lin.approx_bytes()) / static_cast<double>(sz));
            csv << line;
        }
    }
}

// --------------------------------------------------------------------- engine
Event bench_event(TimeUs ts, unsigned src_index) {
    Event e;
    e.ts = ts;
    e.kind = EventKind::CONN_OPEN;
    e.proto = Proto::TCP;
    e.src = make_ipv4(10, (src_index >> 16) & 0xFF, (src_index >> 8) & 0xFF, src_index & 0xFF);
    e.dst = make_ipv4(10, 255, 0, 1);
    e.sport = 40000;
    e.dport = 8080;  // one benign port: never trips a rule
    return e;
}

EngineConfig bench_cfg() {
    EngineConfig c;
    c.idle_us = 1000000ull * kUsPerSec;  // measure the table, not eviction
    c.max_tracked_sources = 0;
    return c;
}

template <HashMode Mode>
void engine_row(std::ofstream& csv, const char* name, unsigned sources, std::size_t events, int reps) {
    std::mt19937 rng(kSeed);
    std::vector<Event> stream;
    stream.reserve(events);
    for (std::size_t i = 0; i < events; ++i)
        stream.push_back(bench_event((sources + i) * 1000ull, static_cast<unsigned>(rng() % sources)));
    std::vector<double> eps, bps;
    for (int r = 0; r < reps; ++r) {
        BasicEngine<Mode> eng(bench_cfg());
        for (unsigned i = 0; i < sources; ++i) eng.on_event(bench_event(i * 1000ull, i));  // warm: create all
        Timer tm;
        for (const Event& e : stream) g_sink += static_cast<std::size_t>(eng.on_event(e).action);
        eps.push_back(static_cast<double>(events) / (tm.elapsed_ns() / 1e9));
        bps.push_back(static_cast<double>(eng.approx_bytes()) / static_cast<double>(eng.tracked_sources()));
    }
    char line[200];
    std::snprintf(line, sizeof line, "%s,%u,%zu,%.0f,%.1f\n", name, sources, events, median(eps), median(bps));
    csv << line;
}

void bench_engine(const Options& o) {
    std::ofstream csv = open_csv(o, "engine.csv", "hash_mode,sources,events,events_per_s,bytes_per_tracked_source_est");
    const std::vector<unsigned> sizes = o.quick ? std::vector<unsigned>{1000, 10000}
                                                : std::vector<unsigned>{1000, 10000, 100000};
    for (unsigned s : sizes) {
        const std::size_t events = o.quick ? 100000 : std::max<std::size_t>(500000, 5u * s);
        engine_row<HashMode::Chaining>(csv, "chaining", s, events, o.reps);
        engine_row<HashMode::OpenAddressing>(csv, "open_addressing", s, events, o.reps);
        engine_row<HashMode::Std>(csv, "std_unordered_map", s, events, o.reps);
    }
}

// -------------------------------------------------------------------- LRU cap
void bench_lru_cap(const Options& o) {
    std::ofstream csv = open_csv(o, "lru_cap.csv",
                                 "config,cap,distinct_sources,events,events_per_s,tracked_final,cap_evicted,approx_bytes");
    const std::vector<unsigned> caps = o.quick ? std::vector<unsigned>{1000} : std::vector<unsigned>{1000, 10000, 50000};
    for (unsigned cap : caps) {
        const unsigned distinct = cap * 4;  // 4x more sources than the cap allows
        const std::size_t events = o.quick ? 200000 : std::max<std::size_t>(1000000, 10u * distinct);
        std::mt19937 rng(kSeed);
        std::vector<Event> stream;
        stream.reserve(events);
        for (std::size_t i = 0; i < events; ++i)
            stream.push_back(bench_event(i * 1000ull, static_cast<unsigned>(rng() % distinct)));
        for (int capped = 1; capped >= 0; --capped) {
            std::vector<double> eps;
            std::size_t tracked = 0, evicted = 0, bytes = 0;
            for (int r = 0; r < o.reps; ++r) {
                EngineConfig c = bench_cfg();
                c.max_tracked_sources = capped ? cap : 0;
                Engine eng(c);
                Timer tm;
                for (const Event& e : stream) g_sink += static_cast<std::size_t>(eng.on_event(e).action);
                eps.push_back(static_cast<double>(events) / (tm.elapsed_ns() / 1e9));
                tracked = eng.tracked_sources();
                evicted = static_cast<std::size_t>(eng.stats().cap_evicted);
                bytes = eng.approx_bytes();
            }
            char line[256];
            std::snprintf(line, sizeof line, "%s,%u,%u,%zu,%.0f,%zu,%zu,%zu\n", capped ? "capped" : "unbounded",
                          capped ? cap : 0u, distinct, events, median(eps), tracked, evicted, bytes);
            csv << line;
        }
    }
}

// Raw numbers behind hash.csv's bytes_per_entry_est, for checking the estimate by hand.
template <HashMode Mode>
void diag_row(const char* name, std::size_t n) {
    HashTable<Ipv4, std::uint32_t, Ipv4Hash, Mode> t;
    for (std::size_t i = 0; i < n; ++i) t.insert_or_assign(Ipv4{static_cast<std::uint32_t>(i * 2654435761u)}, 1u);
    std::printf("n=%-8zu %-18s size=%zu buckets=%zu load=%.3f approx_bytes=%zu per_entry=%.2f\n", n, name,
                t.size(), t.bucket_count(), t.load_factor(), t.approx_bytes(),
                static_cast<double>(t.approx_bytes()) / static_cast<double>(n));
}

void run_diag() {
    std::printf("pointer_bits=%zu\n", sizeof(void*) * 8);
    std::printf("sizeof(void*)=%zu sizeof(unique_ptr<int>)=%zu sizeof(pair<const Ipv4,uint32_t>)=%zu\n",
                sizeof(void*), sizeof(std::unique_ptr<int>), sizeof(std::pair<const Ipv4, std::uint32_t>));
    for (std::size_t n : {1000u, 10000u, 100000u, 1000000u}) {
        diag_row<HashMode::Chaining>("chaining", n);
        diag_row<HashMode::OpenAddressing>("open_addressing", n);
        diag_row<HashMode::Std>("std_unordered_map", n);
    }
}

}  // namespace

int main(int argc, char** argv) {
    Options o;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--quick")) o.quick = true;
        else if (!std::strcmp(argv[i], "--out") && i + 1 < argc) o.out = argv[++i];
        else if (!std::strcmp(argv[i], "--reps") && i + 1 < argc) o.reps = std::max(1, std::atoi(argv[++i]));
        else if (!std::strcmp(argv[i], "--only") && i + 1 < argc) o.only = argv[++i];
        else if (!std::strcmp(argv[i], "--diag")) o.diag = true;
        else {
            std::fprintf(stderr, "usage: hp_bench [--out DIR] [--quick] [--reps N] [--only hash|acl|engine|lru] [--diag]\n");
            return 1;
        }
    }
    if (!o.only.empty() && o.only != "hash" && o.only != "acl" && o.only != "engine" && o.only != "lru") {
        std::fprintf(stderr, "--only takes hash, acl, engine or lru\n");
        return 1;
    }
    if (o.diag) {
        run_diag();
        return 0;
    }
#ifndef NDEBUG
    std::fprintf(stderr, "WARNING: built without NDEBUG (not a Release build): timings are not meaningful.\n");
#endif
    if (sizeof(void*) != 8)
        std::fprintf(stderr, "WARNING: this is a %zu-bit build. Use a 64-bit (x64) build for report numbers: "
                             "pointer size changes the byte figures and the timings.\n", sizeof(void*) * 8);
    {
        std::ofstream info(o.out + "/info.txt");
        info << "seed=" << kSeed << "\nreps=" << o.reps << "\nquick=" << (o.quick ? 1 : 0) << "\n"
             << "pointer_bits=" << sizeof(void*) * 8 << "\n"
#ifdef NDEBUG
             << "optimised_build=1\n"
#else
             << "optimised_build=0\n"
#endif
#if defined(_MSC_VER)
             << "compiler=msvc " << _MSC_VER << "\n";
#elif defined(__clang__)
             << "compiler=clang " << __VERSION__ << "\n";
#elif defined(__GNUC__)
             << "compiler=gcc " << __VERSION__ << "\n";
#else
             << "compiler=unknown\n";
#endif
    }
    if (o.only.empty() || o.only == "hash") bench_hash(o);
    if (o.only.empty() || o.only == "acl") bench_acl(o);
    if (o.only.empty() || o.only == "engine") bench_engine(o);
    if (o.only.empty() || o.only == "lru") bench_lru_cap(o);
    std::fprintf(stderr, "done (checksum %zu)\n", g_sink);
    return 0;
}
