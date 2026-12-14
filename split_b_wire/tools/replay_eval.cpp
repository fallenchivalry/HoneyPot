// hp_replay_eval <trace.pcap> <truth.csv> [options]
// Replays a trace through PcapFileSource into the detector and scores every labelled source
// against the ground truth. With Split A linked (HP_HAVE_A) the detector is the real
// hp::core::Engine configured from config/honeypot.cfg; otherwise it is the mock ThresholdDetector.
//
// Scoring follows the Split A contract doc: an attack is detected when its source reaches
// REDIRECT or stricter inside [start_us, end_us + slack]; benign sources must stay ALLOW.
//   --config PATH         config file (default config/honeypot.cfg)
//   --slack-s N           slack after end_us in seconds (default 35: resolved mode reports a dropped
//                         probe only after wire.half_open_timeout_s)
//   --verify              treat bad checksums as MALFORMED (wire.verify_checksums)
//   --skip-none           mock detector only: do not feed NONE events (the Engine ignores them anyway)
//   --syn-mode MODE       immediate or resolved (overrides the config)
//   --no-tracker          stateless hints only (the MVP behaviour)
//   --compare             run both SYN modes and print them side by side
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <set>

#include "common/config.h"
#include "common/mocks/threshold_detector.h"
#include "pcap/pcap_source.h"
#include "tracegen/tracegen.h"

#ifdef HP_HAVE_A
#include "core.h"
#include "engine/engine.h"
#endif

using namespace hp;
using namespace hp::wire;

namespace {

struct Run {
    // Per source: every non-ALLOW decision as (ts, action), in time order.
    std::map<std::uint32_t, std::vector<std::pair<TimeUs, Action>>> flags;
    std::map<std::string, std::uint64_t> hints;
    SourceStats stats;
    std::string error;
    bool ok = false;
};

const char* hint_name(ScanHint h) {
    switch (h) {
        case ScanHint::NONE: return "NONE";
        case ScanHint::SYN_ONLY: return "SYN_ONLY";
        case ScanHint::CONNECT: return "CONNECT";
        case ScanHint::FIN: return "FIN";
        case ScanHint::NULL_SCAN: return "NULL";
        case ScanHint::XMAS: return "XMAS";
        case ScanHint::ACK: return "ACK";
        case ScanHint::UDP_PROBE: return "UDP_PROBE";
        case ScanHint::MALFORMED: return "MALFORMED";
        default: return "OTHER";
    }
}

const char* action_name(Action a) {
    switch (a) {
        case Action::ALLOW: return "ALLOW";
        case Action::WATCH: return "WATCH";
        case Action::REDIRECT: return "REDIRECT";
        case Action::BLOCK: return "BLOCK";
    }
    return "?";
}

struct Detector {
    std::unique_ptr<IDetector> impl;
    const char* name = "mock ThresholdDetector";
};

Detector make_detector(const Config& cfg) {
    Detector d;
#ifdef HP_HAVE_A
    core::EngineConfig ecfg = core::EngineConfig::from_config(cfg);
    ecfg.trap_ports = cfg.get_ports("gw.trap_ports");  // the engine never reads gw.* itself
    d.impl = std::make_unique<core::Engine>(ecfg);
    d.name = "hp::core::Engine";
#else
    d.impl = std::make_unique<ThresholdDetector>(cfg.get_ports("gw.trap_ports"),
                                                 static_cast<std::size_t>(cfg.get_int("core.port_sweep_distinct", 10)));
#endif
    return d;
}

Run replay(const std::string& path, const SourceOptions& opt, const Config& cfg, bool skip_none) {
    Run r;
    std::unique_ptr<PcapFileSource> src;
    if (!PcapFileSource::open(path, opt, src, r.error)) return r;
    Detector det = make_detector(cfg);
    Event e;
    TimeUs last = 0;
    while (src->next(e)) {
        last = e.ts;
        ++r.hints[hint_name(e.hint)];
#ifndef HP_HAVE_A
        if (skip_none && e.hint == ScanHint::NONE) continue;
#else
        (void)skip_none;
#endif
        const Decision d = det.impl->on_event(e);
        if (d.action != Action::ALLOW) r.flags[e.src.v].emplace_back(e.ts, d.action);
    }
    det.impl->tick(last);
    if (!src->error().empty()) std::fprintf(stderr, "warning: replay ended early: %s\n", src->error().c_str());
    r.stats = src->stats();
    r.ok = true;
    return r;
}

// Strictest action a source reached inside [from, to], and when it first reached `level`.
struct Reach {
    Action max = Action::ALLOW;
    bool reached = false;
    TimeUs first = 0;
};

Reach reach(const Run& r, std::uint32_t src, TimeUs from, TimeUs to, Action level) {
    Reach out;
    auto it = r.flags.find(src);
    if (it == r.flags.end()) return out;
    for (const auto& f : it->second) {
        if (f.first < from || f.first > to) continue;
        if (f.second > out.max) out.max = f.second;
        if (!out.reached && f.second >= level) {
            out.reached = true;
            out.first = f.first;
        }
    }
    return out;
}

struct Verdict {
    const char* text;  // PASS / PARTIAL / MISS / FALSE+
    bool ok;
    std::string detail;
};

Verdict judge(const Run& r, const TruthRow& t, TimeUs slack) {
    const Reach rc = reach(r, t.src.v, t.start, t.end + slack, Action::REDIRECT);
    char buf[48];
    if (t.is_attack()) {
        if (rc.reached) {
            std::snprintf(buf, sizeof buf, "%.2f s", double(rc.first - t.start) / 1e6);
            return {"PASS", true, buf};
        }
        return rc.max >= Action::WATCH ? Verdict{"PARTIAL", false, "reached WATCH only"} : Verdict{"MISS", false, "never flagged"};
    }
    if (rc.max == Action::ALLOW) return {"PASS", true, "-"};
    return {"FALSE+", false, std::string("reached ") + action_name(rc.max)};
}

void print_hints(const Run& r) {
    std::printf("hints:");
    for (const auto& kv : r.hints)
        if (kv.first != "NONE") std::printf("  %s %llu", kv.first.c_str(), (unsigned long long)kv.second);
    std::printf("  (NONE %llu)\n", (unsigned long long)(r.hints.count("NONE") ? r.hints.at("NONE") : 0));
}

// Per labelled source: an attack is a true positive when it reaches REDIRECT in its window (PARTIAL,
// WATCH only, is a false negative); a benign source is a false positive when it leaves ALLOW.
struct Tally {
    int pass = 0, partial = 0, miss = 0, fp = 0;
    int tp = 0, fn = 0, tn = 0;
    double precision() const { return tp + fp ? double(tp) / (tp + fp) : 1.0; }
    double recall() const { return tp + fn ? double(tp) / (tp + fn) : 1.0; }
    double f1() const {
        const double p = precision(), r = recall();
        return p + r > 0 ? 2 * p * r / (p + r) : 0.0;
    }
};

Tally tally(const Run& r, const std::vector<TruthRow>& truth, TimeUs slack) {
    Tally t;
    for (const TruthRow& row : truth) {
        const Verdict v = judge(r, row, slack);
        if (v.ok) ++t.pass;
        else if (!std::strcmp(v.text, "PARTIAL")) ++t.partial;
        else if (!std::strcmp(v.text, "MISS")) ++t.miss;
        else ++t.fp;
        if (row.is_attack()) v.ok ? ++t.tp : ++t.fn;
        else if (v.ok) ++t.tn;
    }
    return t;
}

void print_tally(const Tally& t) {
    std::printf("PASS %d  PARTIAL %d  MISS %d  FALSE+ %d   precision %.2f  recall %.2f  F1 %.2f\n", t.pass, t.partial,
                t.miss, t.fp, t.precision(), t.recall(), t.f1());
}

// ---- --json: one object for app/console (no third-party JSON library: everything is ours) ----

std::string jstr(const std::string& s) {
    std::string o = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') o += '\\';
        o += c;
    }
    return o + "\"";
}

std::string json_run(const Run& r, const std::vector<TruthRow>& truth, TimeUs slack, const SourceOptions& opt) {
    char buf[256];
    std::string o = "{";
    o += "\"syn_mode\":" + jstr(opt.use_tracker ? (opt.tracker.syn_resolved ? "resolved" : "immediate") : "stateless");
    std::snprintf(buf, sizeof buf,
                  ",\"stats\":{\"packets\":%llu,\"events\":%llu,\"non_ip\":%llu,\"malformed\":%llu,\"ts_clamped\":%llu,"
                  "\"auth_attempts\":%llu}",
                  (unsigned long long)r.stats.packets_read, (unsigned long long)r.stats.events,
                  (unsigned long long)r.stats.skipped_non_ip, (unsigned long long)r.stats.malformed_events,
                  (unsigned long long)r.stats.ts_clamped, (unsigned long long)r.stats.auth_attempts);
    o += buf;
    o += ",\"hints\":{";
    bool first = true;
    for (const auto& kv : r.hints) {
        o += (first ? "" : ",") + jstr(kv.first) + ":" + std::to_string(kv.second);
        first = false;
    }
    o += "},\"sources\":[";
    std::set<std::uint32_t> labelled;
    first = true;
    for (const TruthRow& t : truth) {
        labelled.insert(t.src.v);
        const Verdict v = judge(r, t, slack);
        const Reach x = reach(r, t.src.v, t.start, t.end + slack, Action::REDIRECT);
        o += first ? "{" : ",{";
        first = false;
        o += "\"src\":" + jstr(to_string(t.src)) + ",\"class\":" + jstr(t.cls) + ",\"attack\":" +
             (t.is_attack() ? "true" : "false") + ",\"verdict\":" + jstr(v.text) + ",\"level\":" + jstr(action_name(x.max));
        if (x.reached && t.is_attack()) {
            std::snprintf(buf, sizeof buf, ",\"latency_s\":%.3f", double(x.first - t.start) / 1e6);
            o += buf;
        }
        std::snprintf(buf, sizeof buf, ",\"start_us\":%llu,\"end_us\":%llu}", (unsigned long long)t.start,
                      (unsigned long long)t.end);
        o += buf;
    }
    o += "],\"unlabelled\":[";
    first = true;
    for (const auto& kv : r.flags) {
        if (labelled.count(kv.first)) continue;
        Action worst = Action::ALLOW;
        for (const auto& f : kv.second) worst = std::max(worst, f.second);
        o += (first ? "{" : ",{") + std::string("\"src\":") + jstr(to_string(Ipv4{kv.first})) + ",\"level\":" +
             jstr(action_name(worst)) + "}";
        first = false;
    }
    const Tally t = tally(r, truth, slack);
    std::snprintf(buf, sizeof buf,
                  "],\"tally\":{\"tp\":%d,\"fp\":%d,\"fn\":%d,\"tn\":%d,\"partial\":%d,\"miss\":%d,"
                  "\"precision\":%.4f,\"recall\":%.4f,\"f1\":%.4f}}",
                  t.tp, t.fp, t.fn, t.tn, t.partial, t.miss, t.precision(), t.recall(), t.f1());
    o += buf;
    return o;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr,
                     "usage: hp_replay_eval <trace.pcap> <truth.csv> [--config PATH] [--slack-s N] [--verify] [--skip-none]\n"
                     "                      [--syn-mode immediate|resolved] [--no-tracker] [--compare] [--json]\n");
        return 1;
    }
    bool skip_none = false, compare = false, mode_given = false, json = false;
    std::string config_path = "config/honeypot.cfg";
    long long slack_s = 35;
    SourceOptions opt;
    bool verify = false, no_tracker = false, resolved = false;
    for (int i = 3; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--verify")) verify = true;
        else if (!std::strcmp(argv[i], "--skip-none")) skip_none = true;
        else if (!std::strcmp(argv[i], "--no-tracker")) no_tracker = true;
        else if (!std::strcmp(argv[i], "--compare")) compare = true;
        else if (!std::strcmp(argv[i], "--json")) json = true;
        else if (!std::strcmp(argv[i], "--config") && i + 1 < argc) config_path = argv[++i];
        else if (!std::strcmp(argv[i], "--slack-s") && i + 1 < argc) slack_s = std::atoll(argv[++i]);
        else if (!std::strcmp(argv[i], "--syn-mode") && i + 1 < argc) {
            resolved = std::strcmp(argv[++i], "resolved") == 0;
            mode_given = true;
        } else {
            std::fprintf(stderr, "unknown option %s\n", argv[i]);
            return 1;
        }
    }

    Config cfg;
    cfg.load(config_path);  // optional; defaults apply if missing
    opt = SourceOptions::from_config(cfg);
    opt.verify_checksums = opt.verify_checksums || verify;
    if (no_tracker) opt.use_tracker = false;
    if (mode_given) opt.tracker.syn_resolved = resolved;
    const TimeUs slack = static_cast<TimeUs>(slack_s < 0 ? 0 : slack_s) * kUsPerSec;

    std::vector<TruthRow> truth;
    {
        std::ifstream f(argv[2]);
        if (!f || !read_truth_csv(f, truth)) {
            std::fprintf(stderr, "cannot read truth file %s\n", argv[2]);
            return 1;
        }
    }
    const Detector probe = make_detector(cfg);

    if (compare) {
        SourceOptions a = opt, b = opt;
        a.use_tracker = b.use_tracker = true;
        a.tracker.syn_resolved = false;
        b.tracker.syn_resolved = true;
        const Run ra = replay(argv[1], a, cfg, skip_none), rb = replay(argv[1], b, cfg, skip_none);
        if (!ra.ok || !rb.ok) {
            std::fprintf(stderr, "%s\n", ra.ok ? rb.error.c_str() : ra.error.c_str());
            return 1;
        }
        if (json) {
            std::printf("{\"detector\":%s,\"slack_s\":%lld,\"modes\":{\"immediate\":%s,\"resolved\":%s}}\n",
                        jstr(probe.name).c_str(), slack_s, json_run(ra, truth, slack, a).c_str(),
                        json_run(rb, truth, slack, b).c_str());
            return 0;
        }
        std::printf("SYN hint modes side by side (%s, slack %lld s)\n\n", probe.name, slack_s);
        std::printf("%-12s %-17s %-7s | %-8s %-9s %-9s | %-8s %-9s %-9s\n", "source", "class", "truth", "immed.", "level", "latency",
                    "resolved", "level", "latency");
        for (const TruthRow& t : truth) {
            const Verdict va = judge(ra, t, slack), vb = judge(rb, t, slack);
            const Reach xa = reach(ra, t.src.v, t.start, t.end + slack, Action::REDIRECT);
            const Reach xb = reach(rb, t.src.v, t.start, t.end + slack, Action::REDIRECT);
            std::printf("%-12s %-17s %-7s | %-8s %-9s %-9s | %-8s %-9s %-9s\n", to_string(t.src).c_str(), t.cls.c_str(),
                        t.is_attack() ? "attack" : "benign", va.text, action_name(xa.max), va.detail.c_str(), vb.text,
                        action_name(xb.max), vb.detail.c_str());
        }
        std::printf("\nimmediate: ");
        print_hints(ra);
        std::printf("           ");
        print_tally(tally(ra, truth, slack));
        std::printf("resolved:  ");
        print_hints(rb);
        std::printf("           ");
        print_tally(tally(rb, truth, slack));
        return 0;
    }

    const Run r = replay(argv[1], opt, cfg, skip_none);
    if (!r.ok) {
        std::fprintf(stderr, "%s\n", r.error.c_str());
        return 1;
    }
    if (json) {
        std::printf("{\"detector\":%s,\"slack_s\":%lld,\"modes\":{%s:%s}}\n", jstr(probe.name).c_str(), slack_s,
                    jstr(opt.use_tracker ? (opt.tracker.syn_resolved ? "resolved" : "immediate") : "stateless").c_str(),
                    json_run(r, truth, slack, opt).c_str());
        const Tally jt = tally(r, truth, slack);
        return (jt.partial == 0 && jt.miss == 0 && jt.fp == 0) ? 0 : 3;
    }
    std::printf("replayed %llu packets -> %llu events (%llu non-IP skipped, %llu malformed, %llu ts clamped); %s; %s%s\n",
                (unsigned long long)r.stats.packets_read, (unsigned long long)r.stats.events,
                (unsigned long long)r.stats.skipped_non_ip, (unsigned long long)r.stats.malformed_events,
                (unsigned long long)r.stats.ts_clamped, probe.name, opt.use_tracker ? "tracker on, SYN mode " : "tracker off",
                opt.use_tracker ? (opt.tracker.syn_resolved ? "resolved" : "immediate") : "");
    if (r.stats.tso_zero_len || r.stats.snap_truncated)
        std::printf("accepted from the capture: %llu offloaded (IP length 0), %llu cut by snaplen\n",
                    (unsigned long long)r.stats.tso_zero_len, (unsigned long long)r.stats.snap_truncated);
    if (r.stats.malformed_events) std::printf("run hp_pcap_stats on this file to list the malformed frames and why\n");
    if (r.stats.auth_attempts)
        std::printf("FTP: %llu failed logins -> AUTH_ATTEMPT events\n", (unsigned long long)r.stats.auth_attempts);
    print_hints(r);
    std::printf("\n%-12s %-17s %-7s %-9s %-9s %s\n", "source", "class", "truth", "verdict", "level", "detect latency / note");
    std::set<std::uint32_t> labelled;
    for (const TruthRow& t : truth) {
        labelled.insert(t.src.v);
        const Verdict v = judge(r, t, slack);
        const Reach x = reach(r, t.src.v, t.start, t.end + slack, Action::REDIRECT);
        std::printf("%-12s %-17s %-7s %-9s %-9s %s\n", to_string(t.src).c_str(), t.cls.c_str(), t.is_attack() ? "attack" : "benign",
                    v.text, action_name(x.max), v.detail.c_str());
    }
    for (const auto& kv : r.flags)
        if (!labelled.count(kv.first)) {
            Action worst = Action::ALLOW;
            for (const auto& f : kv.second) worst = std::max(worst, f.second);
            std::printf("%-12s %-17s %-7s %-9s %-9s\n", to_string(Ipv4{kv.first}).c_str(), "(unlabelled)", "-", "FALSE+", action_name(worst));
        }
    std::printf("\n");
    const Tally t = tally(r, truth, slack);
    print_tally(t);
    return (t.partial == 0 && t.miss == 0 && t.fp == 0) ? 0 : 3;
}
