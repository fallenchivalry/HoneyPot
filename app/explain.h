#pragma once
// Debug and teaching records for hp_app --explain (read by app/console). Nothing here changes a
// decision: the engine keeps an EvalTrace of its last on_event call, and this layer writes it out.
//
//   config   once at start: the thresholds, points and windows the engine is using
//   explain  after every event: what each rule saw, what fired, the score before and after,
//            and why the action is lower than the score alone would give (escalation caps)
//   ds       once a second: the engine's data structures (table slots, heap, memory)
//
// These record types are additive. The contract's event/decision/stat schema is unchanged, and
// Split C's dashboard ignores types it does not know about (they show only in its raw feed).
#include <cstdio>
#include <string>

#include "common/config.h"
#include "common/interfaces.h"
#include "common/log.h"
#include "common/names.h"
#include "engine/engine.h"

namespace hp {
namespace app {

// LogRecord::num only takes integers; scores are fractional because of decay.
inline void put_real(LogRecord& r, const char* key, double v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%.2f", v);
    r.fields.push_back(LogRecord::Field{key, buf, true});
}

inline void put_int(LogRecord& r, const char* key, long long v) {
    r.fields.push_back(LogRecord::Field{key, std::to_string(v), true});
}

inline std::string fired_list(const core::EvalTrace& t) {
    std::string out;
    for (unsigned i = 1; i < 8; ++i) {  // Reason values 1..7 (0 is NONE)
        if (!t.fired_rule(static_cast<Reason>(i))) continue;
        if (!out.empty()) out += ",";
        out += to_string(static_cast<Reason>(i));
    }
    return out;
}

inline const char* path_name(core::EvalTrace::Path p) {
    switch (p) {
        case core::EvalTrace::Path::RULES: return "rules";
        case core::EvalTrace::Path::STICKY: return "sticky";
        case core::EvalTrace::Path::ACL: return "acl";
    }
    return "?";
}

inline const char* cap_name(core::EvalTrace::Cap c) {
    switch (c) {
        case core::EvalTrace::Cap::NONE: return "";
        case core::EvalTrace::Cap::FIRST_OFFENCE_BLOCK: return "first_offence_block";
        case core::EvalTrace::Cap::NO_FRESH_OFFENCE: return "no_fresh_offence";
        case core::EvalTrace::Cap::BRUTE_ONLY: return "brute_only";
    }
    return "";
}

// Everything a reader needs to turn an explain record into a sentence ("+40 for the port sweep,
// 10 of 10 ports in 10 s"), written once so explain records stay small.
inline LogRecord config_record(TimeUs t, const core::EngineConfig& c, const Config& cfg, const char* mode) {
    LogRecord r(t, "config");
    r.str("mode", mode);
    put_real(r, "score_watch", c.score_watch);
    put_real(r, "score_redirect", c.score_redirect);
    put_real(r, "score_block", c.score_block);
    put_real(r, "points_trap", c.points_trap);
    put_real(r, "points_sweep", c.points_sweep);
    put_real(r, "points_slow_sweep", c.points_slow_sweep);
    put_real(r, "points_syn", c.points_syn);
    put_real(r, "points_badflags", c.points_badflags);
    put_real(r, "points_brute", c.points_brute);
    put_real(r, "decay_per_s", c.decay_per_s);
    r.num("port_sweep_distinct", c.port_sweep_distinct)
        .num("sweep_window_s", c.sweep_window_us / kUsPerSec)
        .num("slow_sweep_distinct", c.slow_sweep_distinct)
        .num("slow_sweep_window_s", c.slow_sweep_window_us / kUsPerSec)
        .num("syn_rate_max", c.syn_rate_max)
        .num("syn_window_s", c.syn_window_us / kUsPerSec)
        .num("bruteforce_attempts", c.bruteforce_attempts)
        .num("auth_window_s", c.auth_window_us / kUsPerSec)
        .num("ban_s", c.ban_us / kUsPerSec)
        .num("block_ban_s", c.block_ban_us / kUsPerSec)
        .num("max_tracked_sources", c.max_tracked_sources);
    std::string traps;
    for (std::uint16_t p : c.trap_ports) traps += (traps.empty() ? "" : ",") + std::to_string(p);
    r.str("trap_ports", traps);
    r.str("syn_hint_mode", cfg.get("wire.syn_hint_mode", "immediate"));
    r.num("acl_allow", c.acl_allow.size()).num("acl_block", c.acl_block.size());
    return r;
}

// The engine's data structures as they stand (DSA view): one record per heartbeat.
template <typename Eng>
LogRecord ds_record(const Eng& eng, TimeUs t) {
    LogRecord r(t, "ds");
    const std::size_t n = eng.tracked_sources(), slots = eng.slots_allocated();
    r.num("tracked_sources", n)
        .num("table_slots", slots)
        .num("pending_expiries", eng.pending_expiries())
        .num("approx_bytes", eng.approx_bytes());
    put_real(r, "load_factor", slots ? static_cast<double>(n) / static_cast<double>(slots) : 0.0);
    return r;
}

// Passes every call to the engine, then writes the engine's own account of it.
template <typename Eng>
class ExplainingDetector : public IDetector {
public:
    ExplainingDetector(Eng& eng, ILogSink& sink) : eng_(eng), sink_(sink) {}

    Decision on_event(const Event& e) override {
        const Decision d = eng_.on_event(e);
        const core::EvalTrace& x = eng_.last_eval();
        LogRecord r(e.ts, "explain");
        r.str("src", to_string(e.src))
            .num("dport", e.dport)
            .str("kind", to_string(e.kind))
            .str("hint", to_string(e.hint))
            .str("path", path_name(x.path));
        put_real(r, "score_before", x.score_before);
        put_real(r, "score", x.path == core::EvalTrace::Path::ACL ? 0.0 : x.score_after);
        r.str("action", to_string(d.action)).str("reason", to_string(d.reason)).str("fired", fired_list(x));
        r.str("cap", cap_name(x.cap)).num("probe", x.probe ? 1 : 0);
        put_int(r, "ports", x.ports_in_window);
        put_int(r, "slow_ports", x.slow_ports_in_window);
        r.num("slow", x.slow_fired ? 1 : 0);
        put_int(r, "syn", x.syn_in_window);
        put_int(r, "auth", x.auth_in_window);
        r.num("strikes", x.strikes).num("expires", d.expires);
        sink_.write(r);
        return d;
    }
    void tick(TimeUs now) override { eng_.tick(now); }

private:
    Eng& eng_;
    ILogSink& sink_;
};

}  // namespace app
}  // namespace hp
