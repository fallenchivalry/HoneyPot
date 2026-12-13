#pragma once
// Split A: binary min-heap (DSA W10). Namespace hp::core.
//
// Used by the engine to expire bans and idle sources. Deletion is LAZY: the
// heap never searches for an entry to remove. When a source's expiry changes,
// push a new entry; when an old one reaches the top, the caller checks it
// against the current state and discards it if stale (see tests for the
// pattern). That keeps every operation O(log n) with no handle bookkeeping.
//
// - push O(log n), pop O(log n), top O(1), size/empty O(1).
// - Compare(a, b) == true means a has HIGHER priority (comes out first).
//   Default std::less<T> gives the smallest element at top().
// - Hand-written sift-up/sift-down over a std::vector (no std::push_heap).
#include <cstddef>
#include <functional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace hp {
namespace core {

template <typename T, typename Compare = std::less<T>>
class MinHeap {
public:
    explicit MinHeap(Compare cmp = Compare()) : cmp_(std::move(cmp)) {}

    std::size_t size() const { return a_.size(); }
    bool empty() const { return a_.empty(); }
    void clear() { a_.clear(); }

    void push(T v) {
        a_.push_back(std::move(v));
        sift_up(a_.size() - 1);
    }

    const T& top() const {
        if (a_.empty()) throw std::out_of_range("MinHeap is empty");
        return a_.front();
    }

    // Removes the top element. Precondition: !empty().
    void pop() {
        if (a_.empty()) throw std::out_of_range("MinHeap is empty");
        a_.front() = std::move(a_.back());
        a_.pop_back();
        if (!a_.empty()) sift_down(0);
    }

private:
    static std::size_t parent(std::size_t i) { return (i - 1) / 2; }

    void sift_up(std::size_t i) {
        while (i > 0) {
            const std::size_t p = parent(i);
            if (!cmp_(a_[i], a_[p])) break;
            std::swap(a_[i], a_[p]);
            i = p;
        }
    }

    void sift_down(std::size_t i) {
        const std::size_t n = a_.size();
        for (;;) {
            std::size_t best = i;
            const std::size_t l = 2 * i + 1, r = l + 1;
            if (l < n && cmp_(a_[l], a_[best])) best = l;
            if (r < n && cmp_(a_[r], a_[best])) best = r;
            if (best == i) break;
            std::swap(a_[i], a_[best]);
            i = best;
        }
    }

    std::vector<T> a_;
    Compare cmp_;
};

}  // namespace core
}  // namespace hp
