#pragma once
// Split A: sliding-window event counter built on RingBuffer (DSA W4).
// Namespace hp::core.
//
// Answers "how many events in the last window_us microseconds?" for one
// source (SYN-only packets, failed logins, ...). Time comes from the caller
// (Event::ts or IClock), never from the system clock.
//
// - add(ts) O(1) amortized, count(now) O(1) amortized: each timestamp is
//   pushed once and evicted once.
// - Memory is bounded by max_events per counter. If more than max_events land
//   inside one window the oldest are overwritten, so count() saturates at
//   max_events. Choose max_events above the largest rule threshold.
// - An event at time ts is inside the window while now < ts + window_us,
//   i.e. the window is the half-open interval (now - window_us, now].
// - Timestamps must be non-decreasing (true for replayed traces and live time).
#include <cstddef>

#include "common/types.h"
#include "ds/ring_buffer.h"

namespace hp {
namespace core {

class SlidingWindowCounter {
public:
    SlidingWindowCounter(TimeUs window_us, std::size_t max_events)
        : window_us_(window_us), buf_(max_events) {}

    TimeUs window() const { return window_us_; }

    void add(TimeUs ts) {
        evict(ts);
        buf_.push_back(ts);
    }

    // Events still inside the window at time `now`.
    std::size_t count(TimeUs now) {
        evict(now);
        return buf_.size();
    }

    bool empty() const { return buf_.empty(); }
    void clear() { buf_.clear(); }

private:
    void evict(TimeUs now) {
        while (!buf_.empty() && buf_.front() + window_us_ <= now) buf_.pop_front();
    }

    TimeUs window_us_;
    RingBuffer<TimeUs> buf_;
};

}  // namespace core
}  // namespace hp
