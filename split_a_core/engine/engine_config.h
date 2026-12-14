#pragma once
// Split A: engine settings. Namespace hp::core.
//
// from_config reads only core.* keys (README rule 6). Trap ports live under
// gw.* in the shared file, so the caller passes them in (app/main.cpp reads
// gw.trap_ports and sets trap_ports), exactly as it does for ThresholdDetector.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "common/config.h"
#include "common/types.h"
#include "engine/acl.h"

namespace hp {
namespace core {

struct EngineConfig {
    std::vector<std::uint16_t> trap_ports;  // any event to these ports is a TRAP_HIT

    // Static CIDR lists (core.acl_allow, core.acl_block). An allowlist match always
    // wins; a blocklist match is BLOCK with reason ACL_BLOCK. Neither creates
    // per-source state, so listed sources cost no memory.
    std::vector<AclEntry> acl_allow;
    std::vector<AclEntry> acl_block;
    std::vector<std::string> acl_rejected;  // malformed list entries from_config skipped; the app
                                            // should print each one loudly (they are never fatal)

    // Each rule has its own window (all stored as microseconds; seconds are
    // converted once, in from_config).
    TimeUs sweep_window_us = 10 * kUsPerSec;  // core.port_sweep_window_s
    TimeUs slow_sweep_window_us = 300 * kUsPerSec;  // core.slow_sweep_window_s (long window: slow scans)
    TimeUs syn_window_us = 10 * kUsPerSec;    // core.syn_rate_window_s   (default: sweep window)
    TimeUs auth_window_us = 10 * kUsPerSec;   // core.bruteforce_window_s (default: sweep window)

    std::size_t port_sweep_distinct = 10;   // core.port_sweep_distinct (>= N distinct ports)
    std::size_t slow_sweep_distinct = 15;   // core.slow_sweep_distinct (>= N distinct ports in the long window;
                                            // 0 turns the slow rule off)
    std::size_t syn_rate_max = 50;          // core.syn_rate_max ("more than N" SYNs in the window)
    std::size_t bruteforce_attempts = 5;    // core.bruteforce_attempts (>= N AUTH_ATTEMPTs in the window)

    // score >= watch -> WATCH, >= redirect -> REDIRECT, >= block -> BLOCK
    double score_watch = 30;                // core.score_watch
    double score_redirect = 60;             // core.score_redirect
    double score_block = 90;                // core.score_block

    double points_trap = 60;                // core.points_trap   (one hit alone redirects)
    double points_sweep = 40;               // core.points_sweep
    double points_slow_sweep = 60;          // core.points_slow_sweep: 15 distinct ports over minutes is deliberate,
                                            // so one firing alone redirects (the fast sweep needs two at the defaults)
    double points_syn = 40;                 // core.points_syn
    double points_brute = 60;               // core.points_brute: credentials typed into a completed connection
                                            // cannot be spoofed, so one burst alone redirects. Applies to a
                                            // source that is NOT banned (replay traces); a redirected source
                                            // is already banned, so its attempts extend the ban instead.
    double points_badflags = 40;            // core.points_badflags: one stray packet = WATCH,
                                            // a second within ~40 s = REDIRECT (deliberate:
                                            // stateless packets can be spoofed, so one must
                                            // never redirect an address on its own)
    double decay_per_s = 0.5;               // core.score_decay_per_min / 60

    TimeUs ban_us = 60 * kUsPerSec;         // core.ban_s        (REDIRECT stickiness)
    TimeUs block_ban_us = 600 * kUsPerSec;  // core.block_ban_s  (BLOCK stickiness)
    TimeUs idle_us = 300 * kUsPerSec;       // core.idle_s       (forget quiet sources)

    // Brute force against a REDIRECT ban: each burst of bruteforce_attempts attempts in the
    // window pushes the ban's end to (burst time + ban_us), but never past
    // (ban start + bruteforce_max_ban_us). The cap stops a persistent attacker pinning a
    // source in the table (and its heap entries) forever.
    TimeUs bruteforce_max_ban_us = 300 * kUsPerSec;  // core.bruteforce_max_ban_s (default 5 x ban_s)

    // Cap on tracked sources (core.max_tracked_sources, 0 = unlimited). At the cap a
    // new source evicts the least recently seen UNBANNED one; banned sources are
    // only evicted when every tracked source is banned.
    std::size_t max_tracked_sources = 100000;

    static EngineConfig from_config(const Config& c) {
        EngineConfig e;
        // Windows: the sweep window defaults to 10 s; the others default to it so a
        // config file written before they existed behaves as it did.
        const long long sweep_s = std::max<long long>(1, c.get_int("core.port_sweep_window_s", 10));
        e.sweep_window_us = static_cast<TimeUs>(sweep_s) * kUsPerSec;
        e.slow_sweep_window_us = secs(c, "core.slow_sweep_window_s", 300);
        e.syn_window_us = secs(c, "core.syn_rate_window_s", sweep_s);
        e.auth_window_us = secs(c, "core.bruteforce_window_s", sweep_s);
        e.port_sweep_distinct = count(c, "core.port_sweep_distinct", 10);
        // (The old name core.syn_rate_per_window is no longer read: plan open item, removed when
        // the evaluation work started so every result uses one key.)
        e.slow_sweep_distinct =
            static_cast<std::size_t>(std::max<long long>(0, c.get_int("core.slow_sweep_distinct", 15)));
        e.syn_rate_max = count(c, "core.syn_rate_max", 50);
        e.bruteforce_attempts = count(c, "core.bruteforce_attempts", 5);
        e.score_watch = static_cast<double>(c.get_int("core.score_watch", 30));
        e.score_redirect = static_cast<double>(c.get_int("core.score_redirect", 60));
        e.score_block = static_cast<double>(c.get_int("core.score_block", 90));
        e.points_trap = static_cast<double>(c.get_int("core.points_trap", 60));
        e.points_sweep = static_cast<double>(c.get_int("core.points_sweep", 40));
        e.points_slow_sweep = static_cast<double>(c.get_int("core.points_slow_sweep", 60));
        e.points_syn = static_cast<double>(c.get_int("core.points_syn", 40));
        e.points_badflags = static_cast<double>(c.get_int("core.points_badflags", 40));
        e.points_brute = static_cast<double>(c.get_int("core.points_brute", 60));
        e.decay_per_s = static_cast<double>(c.get_int("core.score_decay_per_min", 30)) / 60.0;
        e.acl_allow = parse_acl_list(c.get("core.acl_allow"), &e.acl_rejected);
        e.acl_block = parse_acl_list(c.get("core.acl_block"), &e.acl_rejected);
        e.ban_us = secs(c, "core.ban_s", 60);
        e.block_ban_us = secs(c, "core.block_ban_s", 600);
        e.idle_us = secs(c, "core.idle_s", 300);
        e.bruteforce_max_ban_us =
            secs(c, "core.bruteforce_max_ban_s", static_cast<long long>(5 * (e.ban_us / kUsPerSec)));
        e.max_tracked_sources =
            static_cast<std::size_t>(std::max<long long>(0, c.get_int("core.max_tracked_sources", 100000)));
        return e;
    }

private:
    static TimeUs secs(const Config& c, const char* key, long long def) {
        return static_cast<TimeUs>(std::max<long long>(1, c.get_int(key, def))) * kUsPerSec;
    }
    static std::size_t count(const Config& c, const char* key, long long def) {
        return static_cast<std::size_t>(std::max<long long>(1, c.get_int(key, def)));
    }
};

}  // namespace core
}  // namespace hp
