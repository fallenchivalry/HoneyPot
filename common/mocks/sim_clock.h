#pragma once
#include "common/interfaces.h"

namespace hp {

// Manually advanced clock: makes replay and tests deterministic.
class SimClock : public IClock {
public:
    explicit SimClock(TimeUs start = 0) : t_(start) {}
    TimeUs now() override { return t_; }
    void set(TimeUs t) { t_ = t; }
    void advance(TimeUs dt) { t_ += dt; }

private:
    TimeUs t_;
};

}  // namespace hp
