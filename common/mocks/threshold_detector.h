#pragma once
#include <cstddef>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "common/interfaces.h"

namespace hp {

// Deliberately naive detector built on std containers. Splits B and C use it
// until Split A's real engine lands. Do NOT copy its logic into Split A.
//   - any event to a trap port       -> REDIRECT (TRAP_HIT)
//   - >= N distinct destination ports -> REDIRECT (PORT_SWEEP)
// A flagged source stays flagged for ban_us.
class ThresholdDetector : public IDetector {
public:
    explicit ThresholdDetector(std::vector<std::uint16_t> trap_ports = {},
                               std::size_t distinct_port_threshold = 10,
                               TimeUs ban_us = 60 * kUsPerSec)
        : trap_(trap_ports.begin(), trap_ports.end()),
          threshold_(distinct_port_threshold),
          ban_us_(ban_us) {}

    Decision on_event(const Event& e) override {
        State& st = state_[e.src];
        Decision d;
        d.src = e.src;

        if (st.flagged_until > e.ts) return flagged(d, st);

        if (trap_.count(e.dport) != 0) {
            flag(st, e.ts, Reason::TRAP_HIT);
            return flagged(d, st);
        }
        st.ports.insert(e.dport);
        if (st.ports.size() >= threshold_) {
            flag(st, e.ts, Reason::PORT_SWEEP);
            return flagged(d, st);
        }
        return d;  // ALLOW
    }

    void tick(TimeUs) override {}

    std::size_t tracked_sources() const { return state_.size(); }

private:
    struct State {
        std::unordered_set<std::uint16_t> ports;
        TimeUs flagged_until = 0;
        Reason reason = Reason::NONE;
    };

    void flag(State& st, TimeUs now, Reason r) {
        st.flagged_until = now + ban_us_;
        st.reason = r;
    }

    static Decision flagged(Decision d, const State& st) {
        d.action = Action::REDIRECT;
        d.reason = st.reason;
        d.score = 100;
        d.expires = st.flagged_until;
        return d;
    }

    std::unordered_set<std::uint16_t> trap_;
    std::size_t threshold_;
    TimeUs ban_us_;
    std::unordered_map<Ipv4, State, Ipv4Hash> state_;
};

}  // namespace hp
