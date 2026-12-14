#pragma once
// Split A: "top N most suspicious sources" for the dashboard. Namespace hp::core.
//
// Optional and read-only: it never changes a decision or any engine state.
// Off unless core.top_n > 0. One snapshot costs O(K log N) for K tracked sources.
// Statically blocklisted sources have no per-source state, so they do not appear.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "common/config.h"
#include "common/interfaces.h"
#include "common/names.h"
#include "ds/top_n.h"
#include "engine/engine.h"

namespace hp {
namespace core {

constexpr std::size_t kMaxTopN = 50;

// core.top_n: 0 (default) = off, capped at kMaxTopN.
inline std::size_t top_n_from_config(const Config& cfg) {
    const long long n = cfg.get_int("core.top_n", 0);
    if (n <= 0) return 0;
    return n > static_cast<long long>(kMaxTopN) ? kMaxTopN : static_cast<std::size_t>(n);
}

// Higher score first; ties go to the lower address, so output is the same
// whatever order the hash table is walked in.
struct MoreSuspicious {
    bool operator()(const SourceReport& a, const SourceReport& b) const {
        if (a.score != b.score) return a.score > b.score;
        return a.src.v < b.src.v;
    }
};

template <HashMode Mode>
std::vector<SourceReport> top_sources(BasicEngine<Mode>& engine, TimeUs now, std::size_t n) {
    TopN<SourceReport, MoreSuspicious> top(n);
    if (n == 0) return {};
    engine.for_each_source(now, [&](const SourceReport& r) {
        if (r.score >= 1.0) top.offer(r);  // skip sources with nothing against them
    });
    return top.sorted();
}

// One "top" record: n, then src1/score1/action1 ... srcN/scoreN/actionN.
inline LogRecord top_record(TimeUs t, const std::vector<SourceReport>& list) {
    LogRecord r(t, "top");
    r.num("n", list.size());
    for (std::size_t i = 0; i < list.size(); ++i) {
        const std::string k = std::to_string(i + 1);
        r.str("src" + k, to_string(list[i].src))
            .num("score" + k, static_cast<std::uint64_t>(list[i].score))
            .str("action" + k, to_string(list[i].action));
    }
    return r;
}

// Does nothing when n == 0. An empty list is still written, so the dashboard clears.
template <HashMode Mode>
void write_top(BasicEngine<Mode>& engine, ILogSink& sink, TimeUs now, std::size_t n) {
    if (n != 0) sink.write(top_record(now, top_sources(engine, now, n)));
}

}  // namespace core
}  // namespace hp
