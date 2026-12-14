#pragma once
// Split A: per-source detection state. Namespace hp::core.
//
// One SourceState exists per tracked source IP. The engine's rules read and
// update it; SourceTable owns it. Fields are plain on purpose: the engine
// decides how they change.
#include <cstddef>
#include <cstdint>

#include "common/decision.h"
#include "common/types.h"
#include "ds/lru.h"
#include "ds/sliding_window.h"

namespace hp {
namespace core {

// Sizing for each source's sliding-window counters. Every rule that keeps a
// sliding window has its OWN window length, so rules can be tuned independently
// (a SYN burst is a short window, a brute force a longer one).
//
// Capacity bounds memory per source (8 bytes per slot), so set it to the rule's
// threshold + 2 or more: the counter saturates at its capacity, and "count > N"
// must still be able to become true. Memory therefore depends on the threshold,
// NOT on the window length. The engine derives the capacities from its thresholds.
struct SourceConfig {
    TimeUs syn_window_us = 10 * kUsPerSec;   // SYN-rate window (core.syn_rate_window_s)
    TimeUs auth_window_us = 10 * kUsPerSec;  // failed-login window (core.bruteforce_window_s)
    std::size_t syn_capacity = 64;           // SYN-only events kept per source
    std::size_t auth_capacity = 8;           // AUTH_ATTEMPT events kept per source (engine: threshold + 2)
};

struct SourceState {
    SourceState(Ipv4 s, TimeUs now, const SourceConfig& c)
        : src(s),
          first_seen(now),
          last_seen(now),
          score_ts(now),
          syn(c.syn_window_us, c.syn_capacity),
          auth(c.auth_window_us, c.auth_capacity),
          ports(8),
          slow_ports(8) {}

    Ipv4 src;
    TimeUs first_seen;
    TimeUs last_seen;

    // Suspicion score. Rules add points; it decays linearly while the source is
    // not banned. score_ts is the time the decay was last applied.
    double score = 0.0;
    TimeUs score_ts;
    Reason last_reason = Reason::NONE;  // rule that most recently fired
    std::uint8_t strikes = 0;           // REDIRECT bans since the score last hit 0;
                                        // BLOCK is only reachable once this is >= 1

    // Active ban (REDIRECT or BLOCK). While ban_until > now the decision is sticky.
    TimeUs ban_until = 0;               // 0 = not banned
    TimeUs ban_started = 0;             // when the current ban began (caps brute-force extensions)
    Action ban_action = Action::ALLOW;
    std::uint32_t generation = 0;       // engine-wide id of the current ban: lets the expiry heap discard
                                        // stale entries (lazy deletion)

    SlidingWindowCounter syn;           // SYN-only events in the last window
    SlidingWindowCounter auth;          // failed-login attempts in the last window

    // Port-sweep state: destination port -> last time it was probed, ordered by
    // recency. The oldest entry is popped once it leaves the sliding window, so
    // size() is the number of distinct ports probed within the window. Reaching
    // `port_sweep_distinct` fires the rule and clears the list, so memory per
    // source is bounded by that threshold.
    LruList<std::uint16_t, TimeUs> ports;

    // Slow-sweep state: the same idea over a much longer window (core.slow_sweep_window_s,
    // minutes). It catches a scanner that spaces its probes out to stay under the fast
    // window's rate. Reaching `slow_sweep_distinct` fires the rule and clears the list, so
    // memory per source is bounded by that threshold, not by how long the window is.
    LruList<std::uint16_t, TimeUs> slow_ports;

    void touch(TimeUs ts) {
        if (ts > last_seen) last_seen = ts;
    }
};

}  // namespace core
}  // namespace hp
