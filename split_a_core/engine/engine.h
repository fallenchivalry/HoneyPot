#pragma once
// Split A: the detection engine (implements IDetector). Namespace hp::core.
//
// Turns a time-ordered stream of Events into Decisions. Pure logic: no sockets,
// no files, no clock (time comes only from Event::ts / tick(now)).
//
// Per event:
//   1. expire(): pop due bans from the min-heap; forget sources idle for core.idle_s
//      (they sit at the old end of the recency list)
//   1b. static ACLs: allowlist match -> ALLOW (ACL_ALLOW), else blocklist match ->
//      BLOCK (ACL_BLOCK); both are prefix-trie lookups and skip the rules entirely
//   2. look up / create the source's SourceState in the SourceTable; at the
//      core.max_tracked_sources cap, first evict the least recently seen source
//   3. if the source has an active ban, return the same (sticky) decision
//   4. decay the score, then run the rules (each adds points when it fires):
//        TRAP_HIT    any event to a trap port
//        BAD_FLAGS   hint FIN, NULL_SCAN or XMAS (flag combinations normal TCP never sends)
//        PORT_SWEEP  >= N distinct destination ports within the sweep window (seconds), or
//                    >= M distinct ports within the much longer slow-sweep window (minutes):
//                    the second catches a scanner that spaces its probes out to stay under the first
//        SYN_RATE    more than N SYN-only packets within the (separate) SYN window
//   5. map the score to ALLOW / WATCH / REDIRECT / BLOCK; REDIRECT and BLOCK start a ban
//
// Escalation policy (so the default response stays REDIRECT, as the ethics
// section requires):
//   * a rule that fires adds points; after one offense the score is usually
//     WATCH or REDIRECT territory;
//   * BLOCK needs score >= core.score_block AND a previous REDIRECT ban
//     ("strikes" >= 1), so a first offense can never jump straight to BLOCK;
//   * a source that fires no rule on an event is never newly banned, it is at
//     most WATCHed while its leftover score decays; the score only decays while
//     the source is not banned, and reaching 0 clears its strikes.
//
// Memory is bounded by core.max_tracked_sources: the table, the two recency
// lists (unbanned / banned) and the expiry heap are all proportional to it. The
// heap holds one entry per ban; entries left stale by evictions are discarded
// when popped, and the heap is rebuilt from the live bans if it ever exceeds
// 2 * cap + 64 entries (amortized O(1) per push).
//
// Complexity per event: O(1) expected for the table lookup, the rules, the
// recency touch and any eviction (hash+list LRU), plus O(log n) per heap
// push/pop (one push per ban).
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>

#include "common/interfaces.h"
#include "ds/hash_table.h"
#include "ds/lru.h"
#include "ds/min_heap.h"
#include "ds/prefix_trie.h"
#include "engine/engine_config.h"
#include "engine/source_table.h"

namespace hp {
namespace core {

struct EngineStats {
    std::uint64_t events = 0;
    std::uint64_t decisions[4] = {0, 0, 0, 0};  // indexed by Action
    std::uint64_t redirects_started = 0;
    std::uint64_t brute_force_hits = 0;   // bursts of failed logins (banned or not)
    std::uint64_t slow_sweep_hits = 0;    // PORT_SWEEP firings from the long window (a subset of the sweeps)
    std::uint64_t ban_extensions = 0;     // REDIRECT bans lengthened by a burst (capped)
    std::uint64_t blocks_started = 0;
    std::uint64_t bans_expired = 0;
    std::uint64_t sources_evicted = 0;  // idle sources forgotten
    std::uint64_t cap_evicted = 0;      // sources evicted to stay under max_tracked_sources
    std::uint64_t banned_evicted = 0;   // ...of which were banned (every tracked source was)
    std::uint64_t acl_allowed = 0;      // events decided by the allowlist
    std::uint64_t acl_blocked = 0;      // events decided by the blocklist
    std::size_t tracked_sources = 0;    // filled in by Engine::stats()
};

// A read-only view of one tracked source (see engine/top_report.h).
// What the engine did with the most recent event, for debugging and teaching (hp_app --explain).
// Pure bookkeeping: filling it in never changes a decision. Counters a rule did not look at on this
// event are -1, so a reader can tell "the rule saw 0" from "the rule did not run".
struct EvalTrace {
    enum class Path : std::uint8_t { RULES, STICKY, ACL };
    // Why the action is lower than the score alone would give (escalation rules, contract doc).
    enum class Cap : std::uint8_t { NONE, FIRST_OFFENCE_BLOCK, NO_FRESH_OFFENCE, BRUTE_ONLY };
    Path path = Path::RULES;
    Cap cap = Cap::NONE;
    double score_before = 0.0;   // after decay, before this event's rules
    double score_after = 0.0;
    std::uint8_t fired = 0;      // bit (1 << Reason) for every rule that fired on this event
    bool probe = false;          // counted toward the port sweep
    std::int32_t ports_in_window = -1;  // distinct probed ports in the sweep window, incl. this one
    std::int32_t slow_ports_in_window = -1;  // distinct probed ports in the slow-sweep window, incl. this one
    bool slow_fired = false;             // the PORT_SWEEP that fired came from the slow-sweep window
    std::int32_t syn_in_window = -1;    // SYN-only events in the SYN-rate window, incl. this one
    std::int32_t auth_in_window = -1;   // failed logins in the brute-force window, incl. this one
    std::uint8_t strikes = 0;
    TimeUs ban_until = 0;
    bool fired_rule(Reason r) const { return (fired >> static_cast<unsigned>(r)) & 1u; }
};

struct SourceReport {
    Ipv4 src;
    double score = 0.0;  // decayed to the time asked for
    Action action = Action::ALLOW;
};

template <HashMode Mode = HashMode::Chaining>
class BasicEngine : public IDetector {
public:
    explicit BasicEngine(EngineConfig cfg = EngineConfig())
        : cfg_(sanitize(std::move(cfg))), table_(make_source_config(cfg_)) {
        for (std::uint16_t p : cfg_.trap_ports) trap_.insert_or_assign(p, 1);
        for (const AclEntry& a : cfg_.acl_allow) allow_.insert(a.prefix, a.len, 1);
        for (const AclEntry& a : cfg_.acl_block) block_.insert(a.prefix, a.len, 1);
    }

    Decision on_event(const Event& e) override {
        ++stats_.events;
        expire(e.ts);
        eval_ = EvalTrace{};

        // Static ACLs come first and need no per-source state. Allow always wins.
        if (allow_.longest_match(e.src.v) != nullptr) {
            ++stats_.acl_allowed;
            eval_.path = EvalTrace::Path::ACL;
            return finish(acl_decision(e, Action::ALLOW, Reason::ACL_ALLOW));
        }
        if (block_.longest_match(e.src.v) != nullptr) {
            ++stats_.acl_blocked;
            eval_.path = EvalTrace::Path::ACL;
            return finish(acl_decision(e, Action::BLOCK, Reason::ACL_BLOCK));
        }

        if (cfg_.max_tracked_sources != 0 && !table_.contains(e.src)) {
            while (table_.size() >= cfg_.max_tracked_sources && evict_for_cap()) {
            }
        }
        SourceState& s = table_.get_or_create(e.src, e.ts);
        s.touch(e.ts);
        if (s.ban_until == 0) recency_.touch(e.src, e.ts); else banned_.touch(e.src, e.ts);

        if (s.ban_until != 0) {
            if (s.ban_until > e.ts) {
                // Decoy logins arrive from sources that are already redirected, so they must be
                // counted BEFORE the sticky return or they would never be seen. They can lengthen
                // a REDIRECT ban (capped) but never score, strike or escalate to BLOCK.
                if (e.kind == EventKind::AUTH_ATTEMPT && s.ban_action == Action::REDIRECT)
                    note_auth_while_banned(s, e.ts);
                eval_.path = EvalTrace::Path::STICKY;
                eval_.score_before = eval_.score_after = s.score;
                eval_.strikes = s.strikes;
                eval_.ban_until = s.ban_until;
                return finish(sticky(s));
            }
            end_ban(s, e.ts);  // defensive: expire() normally already did this
        }
        decay(s, e.ts);
        eval_.score_before = s.score;

        bool fired = false;
        bool other_rule = false;  // did anything besides BRUTE_FORCE fire on this event?
        auto fire = [&](Reason r, double points) {
            s.score += points;
            s.last_reason = r;  // "latest reason": a scanner that then brute-forces shows BRUTE_FORCE
            fired = true;
            eval_.fired = static_cast<std::uint8_t>(eval_.fired | (1u << static_cast<unsigned>(r)));
            if (r != Reason::BRUTE_FORCE) other_rule = true;
        };

        // Stop evaluating further rules once THIS event has pushed the score to
        // REDIRECT. (Not "whenever the score is high": leftover score from an
        // earlier ban must not blind the rules to a source that is still attacking.)
        auto done = [&] { return fired && s.score >= cfg_.score_redirect; };

        // Failed decoy logins are bookkeeping, not connections: even if the decoy's port is in
        // the trap list they must not score as a TRAP_HIT (nor as a probe, see is_probe).
        if (e.kind != EventKind::AUTH_ATTEMPT && trap_.contains(e.dport))
            fire(Reason::TRAP_HIT, cfg_.points_trap);

        // Stateless evidence: these packets can be sent with any forged source
        // address, so one is only WATCH-level (points_badflags < score_redirect).
        // A second within roughly 40 s reaches REDIRECT; a real scan sends one per port.
        if (!done() &&
            (e.hint == ScanHint::FIN || e.hint == ScanHint::NULL_SCAN || e.hint == ScanHint::XMAS))
            fire(Reason::BAD_FLAGS, cfg_.points_badflags);

        if (!done() && is_probe(e)) {
            // Sliding window: drop ports not probed within the window (they sit at
            // the old end of the recency list), then record this probe. size() is
            // then the number of distinct ports probed in (now - window, now].
            while (!s.ports.empty() && s.ports.oldest_value() + cfg_.sweep_window_us <= e.ts)
                s.ports.pop_oldest();
            s.ports.touch(e.dport, e.ts);
            eval_.probe = true;
            eval_.ports_in_window = static_cast<std::int32_t>(s.ports.size());

            // The same bookkeeping over the long window: a scanner that spaces its probes out
            // (one port every few seconds) never has many ports in the short window, but it still
            // touches many distinct ports over a few minutes. Same reason (PORT_SWEEP), its own
            // threshold and points; EvalTrace says which of the two fired.
            const bool slow_on = cfg_.slow_sweep_distinct > 0;
            if (slow_on) {
                while (!s.slow_ports.empty() &&
                       s.slow_ports.oldest_value() + cfg_.slow_sweep_window_us <= e.ts)
                    s.slow_ports.pop_oldest();
                s.slow_ports.touch(e.dport, e.ts);
                eval_.slow_ports_in_window = static_cast<std::int32_t>(s.slow_ports.size());
            }

            if (s.ports.size() >= cfg_.port_sweep_distinct) {
                fire(Reason::PORT_SWEEP, cfg_.points_sweep);
                s.ports.clear();
                s.slow_ports.clear();  // one offence, counted once
            } else if (slow_on && s.slow_ports.size() >= cfg_.slow_sweep_distinct) {
                fire(Reason::PORT_SWEEP, cfg_.points_slow_sweep);
                eval_.slow_fired = true;
                ++stats_.slow_sweep_hits;
                s.slow_ports.clear();
                s.ports.clear();
            }
        }

        if (!done() && e.hint == ScanHint::SYN_ONLY) {
            s.syn.add(e.ts);
            eval_.syn_in_window = static_cast<std::int32_t>(s.syn.count(e.ts));
            if (s.syn.count(e.ts) > cfg_.syn_rate_max) {
                fire(Reason::SYN_RATE, cfg_.points_syn);
                s.syn.clear();
            }
        }

        // Brute force runs last so that every other rule gets its say first. The attempt is
        // always counted; the rule only fires if this event has not already reached REDIRECT.
        if (e.kind == EventKind::AUTH_ATTEMPT) {
            s.auth.add(e.ts);
            eval_.auth_in_window = static_cast<std::int32_t>(s.auth.count(e.ts));
            if (!done() && s.auth.count(e.ts) >= cfg_.bruteforce_attempts) {
                fire(Reason::BRUTE_FORCE, cfg_.points_brute);
                ++stats_.brute_force_hits;
                s.auth.clear();
            }
        }

        Action act = action_for(s.score);
        if (act == Action::BLOCK && s.strikes == 0) {  // no first-offense BLOCK
            act = Action::REDIRECT;
            eval_.cap = EvalTrace::Cap::FIRST_OFFENCE_BLOCK;
        }
        if (!fired && act > Action::WATCH) {  // bans need a fresh offense
            act = Action::WATCH;
            eval_.cap = EvalTrace::Cap::NO_FRESH_OFFENCE;
        }
        // Brute force alone keeps the attacker at the decoy: capped at REDIRECT and no strike.
        // It still reaches BLOCK if another rule fires on the same event.
        const bool brute_only = fired && !other_rule;
        if (brute_only && act > Action::REDIRECT) {
            act = Action::REDIRECT;
            eval_.cap = EvalTrace::Cap::BRUTE_ONLY;
        }
        if (act >= Action::REDIRECT) start_ban(s, e.ts, act, /*strike=*/!brute_only);

        Decision d;
        d.src = e.src;
        d.action = act;
        d.reason = (act == Action::ALLOW && !fired) ? Reason::NONE : s.last_reason;
        d.score = clamp_score(s.score);
        d.expires = act >= Action::REDIRECT ? s.ban_until : 0;
        eval_.score_after = s.score;
        eval_.strikes = s.strikes;
        eval_.ban_until = s.ban_until;
        return finish(d);
    }

    // The engine's own account of the most recent on_event call (see EvalTrace).
    const EvalTrace& last_eval() const { return eval_; }

    // Housekeeping: end due bans and forget idle sources. on_event already does
    // this up to the event's timestamp, so tick only matters at end of stream or
    // when no events are arriving.
    void tick(TimeUs now) override { expire(now); }

    EngineStats stats() const {
        EngineStats s = stats_;
        s.tracked_sources = table_.size();
        return s;
    }
    // One "stat" log record (schema: type "stat"). The engine has no sink, so
    // whoever owns app/main.cpp writes this periodically and at the end:
    //   sink.write(engine.stats_record(now));
    LogRecord stats_record(TimeUs t) const {
        const EngineStats s = stats();
        LogRecord r(t, "stat");
        r.num("events", s.events)
            .num("tracked_sources", static_cast<std::uint64_t>(s.tracked_sources))
            .num("allow", s.decisions[static_cast<std::size_t>(Action::ALLOW)])
            .num("watch", s.decisions[static_cast<std::size_t>(Action::WATCH)])
            .num("redirect", s.decisions[static_cast<std::size_t>(Action::REDIRECT)])
            .num("block", s.decisions[static_cast<std::size_t>(Action::BLOCK)])
            .num("brute_force", s.brute_force_hits)
            .num("slow_sweep", s.slow_sweep_hits)
            .num("ban_extensions", s.ban_extensions)
            .num("bans_expired", s.bans_expired)
            .num("evicted", s.sources_evicted)
            .num("cap_evicted", s.cap_evicted)
            .num("banned_evicted", s.banned_evicted)
            .num("acl_allow", s.acl_allowed)
            .num("acl_block", s.acl_blocked);
        return r;
    }
    std::size_t tracked_sources() const { return table_.size(); }

    // Calls f(const SourceReport&) for every tracked source, in unspecified order, with score and
    // action as they stand at `now`. Changes nothing (non-const only because the table walk is).
    template <typename F>
    void for_each_source(TimeUs now, F f) {
        table_.for_each([&](SourceState& s) {
            SourceReport r;
            r.src = s.src;
            r.score = s.score;
            if (s.ban_until > now) {
                r.action = s.ban_action;  // the score is frozen during a ban
            } else {
                const TimeUs from = s.ban_until != 0 ? s.ban_until : s.score_ts;
                if (now > from)
                    r.score -= cfg_.decay_per_s * static_cast<double>(now - from) / static_cast<double>(kUsPerSec);
                r.score = std::max(r.score, 0.0);
                r.action = r.score >= cfg_.score_watch ? Action::WATCH : Action::ALLOW;  // no ban without a new offence
            }
            f(static_cast<const SourceReport&>(r));
        });
    }
    // Rough total: source table + both recency lists + expiry heap.
    std::size_t approx_bytes() const {
        return table_.approx_bytes() + recency_.approx_bytes() + banned_.approx_bytes() +
               heap_.size() * sizeof(Expiry);
    }
    std::size_t slots_allocated() const { return table_.slots_allocated(); }
    std::size_t pending_expiries() const { return heap_.size(); }
    const EngineConfig& config() const { return cfg_; }

private:
    // One entry per ban. `gen` is the ban's engine-wide generation, so an entry left over from a
    // ban that ended, or from a source that was evicted (and may have come back), is stale.
    struct Expiry {
        TimeUs when;
        Ipv4 src;
        std::uint32_t gen;
        bool operator<(const Expiry& o) const { return when < o.when; }
    };

    static EngineConfig sanitize(EngineConfig c) {
        c.sweep_window_us = std::max<TimeUs>(c.sweep_window_us, 1);
        c.slow_sweep_window_us = std::max<TimeUs>(c.slow_sweep_window_us, c.sweep_window_us);  // never shorter
        c.syn_window_us = std::max<TimeUs>(c.syn_window_us, 1);
        c.auth_window_us = std::max<TimeUs>(c.auth_window_us, 1);
        c.port_sweep_distinct = std::max<std::size_t>(c.port_sweep_distinct, 1);
        c.syn_rate_max = std::max<std::size_t>(c.syn_rate_max, 1);
        c.bruteforce_attempts = std::max<std::size_t>(c.bruteforce_attempts, 1);
        c.bruteforce_max_ban_us = std::max<TimeUs>(c.bruteforce_max_ban_us, c.ban_us);  // cap >= one ban
        return c;
    }
    static SourceConfig make_source_config(const EngineConfig& c) {
        SourceConfig sc;
        sc.syn_window_us = c.syn_window_us;
        sc.auth_window_us = c.auth_window_us;
        // Capacity follows the threshold (it must be able to exceed it), not the
        // window length, so memory per source does not grow with longer windows.
        sc.syn_capacity = c.syn_rate_max + 2;
        sc.auth_capacity = c.bruteforce_attempts + 2;
        return sc;
    }

    // Events that look like a connection attempt to a port (not replies, not
    // decoy-side bookkeeping). Replies from a server have hint NONE, so a busy
    // server is never mistaken for a port scanner.
    //
    // The decision rests on the HINT, not on the event kind: Split B may emit a
    // hint on a synthesized event (for example a SYN_ONLY resolved after the
    // handshake timed out, or CONNECT at the close), whatever kind it gives it.
    // What B must guarantee for such events: proto TCP/UDP, src = the flow
    // initiator, dport = the probed port, ts = the time the hint was resolved.
    // DEPENDENCY ON SPLIT B: ACK only for an ACK with no matching flow, and
    // UDP_PROBE only for a UDP packet to a closed/unanswered port.
    static bool is_probe(const Event& e) {
        if (e.kind == EventKind::AUTH_ATTEMPT) return false;  // decoy-side bookkeeping, whatever its hint
        if (e.proto != Proto::TCP && e.proto != Proto::UDP) return false;
        if (e.kind == EventKind::CONN_OPEN) return true;
        switch (e.hint) {
            case ScanHint::SYN_ONLY:
            case ScanHint::CONNECT:
            case ScanHint::FIN:
            case ScanHint::NULL_SCAN:
            case ScanHint::XMAS:
            case ScanHint::ACK:
            case ScanHint::UDP_PROBE:
                return true;
            default:
                return false;
        }
    }

    Action action_for(double score) const {
        if (score >= cfg_.score_block) return Action::BLOCK;
        if (score >= cfg_.score_redirect) return Action::REDIRECT;
        if (score >= cfg_.score_watch) return Action::WATCH;
        return Action::ALLOW;
    }
    static std::uint16_t clamp_score(double s) {
        return static_cast<std::uint16_t>(std::min(std::max(s, 0.0), 65535.0));
    }

    void decay(SourceState& s, TimeUs now) {
        if (now > s.score_ts) {
            const double elapsed_s = static_cast<double>(now - s.score_ts) / static_cast<double>(kUsPerSec);
            s.score -= cfg_.decay_per_s * elapsed_s;
            s.score_ts = now;
        }
        if (s.score <= 0.0) {
            s.score = 0.0;
            s.strikes = 0;  // amnesty
        }
    }

    void start_ban(SourceState& s, TimeUs now, Action act, bool strike = true) {
        s.ban_until = now + (act == Action::BLOCK ? cfg_.block_ban_us : cfg_.ban_us);
        s.ban_started = now;
        s.ban_action = act;
        s.generation = ++next_generation_;  // engine-wide, so no two bans ever share a generation
        if (act == Action::REDIRECT) {
            if (strike && s.strikes < 255) ++s.strikes;
            ++stats_.redirects_started;
        } else {
            ++stats_.blocks_started;
        }
        recency_.erase(s.src);          // banned sources live in their own, protected list
        banned_.touch(s.src, now);
        push_expiry(s);
    }

    // One heap entry per ban. Entries made stale by an end or an eviction are discarded when
    // they surface (lazy deletion).
    void push_expiry(const SourceState& s) {
        heap_.push(Expiry{s.ban_until, s.src, s.generation});
        if (cfg_.max_tracked_sources != 0 && heap_.size() > 2 * cfg_.max_tracked_sources + 64)
            rebuild_heap();  // evictions left stale entries: keep only the live bans
    }

    // A failed login at the decoy by a source that is under a REDIRECT ban. A burst of
    // bruteforce_attempts within the window extends the ban to (now + ban_us), capped at
    // (ban start + bruteforce_max_ban_us). No new heap entry is pushed: expire() re-arms the
    // single existing entry when it surfaces and finds the ban was extended, so the heap holds
    // one entry per ban however many bursts arrive. Not a strike and no score, so BLOCK
    // escalation is exactly what it was.
    void note_auth_while_banned(SourceState& s, TimeUs now) {
        s.auth.add(now);
        if (s.auth.count(now) < cfg_.bruteforce_attempts) return;
        s.auth.clear();
        s.last_reason = Reason::BRUTE_FORCE;
        ++stats_.brute_force_hits;
        const TimeUs want = std::min(now + cfg_.ban_us, s.ban_started + cfg_.bruteforce_max_ban_us);
        if (want <= s.ban_until) return;  // already at the cap (or the ban already runs longer)
        s.ban_until = want;
        ++stats_.ban_extensions;
    }

    // The score does not decay while banned, so decay restarts at the ban's end.
    // The source's idle clock restarts at `now` (the time the lapse is processed).
    void end_ban(SourceState& s, TimeUs now) {
        s.score_ts = s.ban_until;
        s.ban_until = 0;
        s.ban_action = Action::ALLOW;
        ++stats_.bans_expired;
        banned_.erase(s.src);
        recency_.touch(s.src, now);
    }

    void forget(Ipv4 src) {
        table_.erase(src);
        recency_.erase(src);
        banned_.erase(src);
    }

    // Makes room for one new source: the least recently seen unbanned source goes
    // first; a banned one only if every tracked source is banned. Returns false if
    // there was nothing to evict.
    bool evict_for_cap() {
        if (!recency_.empty()) {
            forget(recency_.oldest_key());
            ++stats_.cap_evicted;
            return true;
        }
        if (!banned_.empty()) {
            forget(banned_.oldest_key());
            ++stats_.cap_evicted;
            ++stats_.banned_evicted;
            return true;
        }
        return false;
    }

    void rebuild_heap() {
        heap_.clear();
        table_.for_each([&](SourceState& st) {
            if (st.ban_until != 0) heap_.push(Expiry{st.ban_until, st.src, st.generation});
        });
    }

    Decision acl_decision(const Event& e, Action act, Reason why) const {
        Decision d;
        d.src = e.src;
        d.action = act;
        d.reason = why;
        d.score = act == Action::BLOCK ? clamp_score(cfg_.score_block) : 0;
        d.expires = 0;  // static ACL: no expiry (contract: expires == 0 means none)
        return d;
    }

    Decision sticky(const SourceState& s) const {
        Decision d;
        d.src = s.src;
        d.action = s.ban_action;
        d.reason = s.last_reason;
        d.score = clamp_score(s.score);
        d.expires = s.ban_until;
        return d;
    }

    Decision finish(const Decision& d) {
        ++stats_.decisions[static_cast<std::size_t>(d.action)];
        return d;
    }

    // Lazy deletion: heap entries are never removed when state changes. Each is
    // checked against the source's CURRENT state when it reaches the top, and
    // discarded if stale (source gone, ban already ended) or re-armed if the ban was
    // extended meanwhile.
    void expire(TimeUs now) {
        while (!heap_.empty() && heap_.top().when <= now) {
            const Expiry x = heap_.top();
            heap_.pop();
            SourceState* s = table_.find(x.src);
            if (s == nullptr || s->generation != x.gen || s->ban_until == 0) continue;  // stale
            if (s->ban_until == x.when)
                end_ban(*s, now);
            else if (s->ban_until > x.when)
                heap_.push(Expiry{s->ban_until, x.src, x.gen});  // ban was extended: re-arm
        }
        // Idle sources: the recency list is ordered by last activity, so the quiet
        // ones are at the old end. Banned sources are not in it, so they are exempt.
        while (!recency_.empty() && recency_.oldest_value() + cfg_.idle_us <= now) {
            forget(recency_.oldest_key());
            ++stats_.sources_evicted;
        }
    }

    EngineConfig cfg_;
    SourceTable<Mode> table_;
    MinHeap<Expiry> heap_;
    LruList<Ipv4, TimeUs, Ipv4Hash> recency_;  // unbanned sources, by last activity (oldest = idle/evict first)
    LruList<Ipv4, TimeUs, Ipv4Hash> banned_;   // banned sources: protected from idle eviction
    HashTable<std::uint16_t, std::uint8_t> trap_;  // set of trap ports
    PrefixTrie<std::uint8_t> allow_;               // CIDR allowlist (longest-prefix trie)
    PrefixTrie<std::uint8_t> block_;               // CIDR blocklist
    EngineStats stats_;
    EvalTrace eval_;  // last_eval(): debugging only, never read by the rules
    std::uint32_t next_generation_ = 0;  // wraps after 2^32 bans; a collision would need a stale entry that old
};

// The engine the integration seam instantiates (README: SEAM 1).
using Engine = BasicEngine<>;

}  // namespace core
}  // namespace hp
