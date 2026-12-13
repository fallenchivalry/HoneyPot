#pragma once
// Wall-clock timer for the benchmark harness ONLY. The library code (ds/, engine/)
// never reads a clock: time there comes from Event::ts / IClock. This header is
// the one place std::chrono is allowed in Split A, because measuring speed needs it.
#include <chrono>

namespace hp {
namespace bench {

class Timer {
public:
    Timer() : t0_(std::chrono::steady_clock::now()) {}
    void restart() { t0_ = std::chrono::steady_clock::now(); }
    double elapsed_ns() const {
        return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0_).count();
    }

private:
    std::chrono::steady_clock::time_point t0_;
};

}  // namespace bench
}  // namespace hp
