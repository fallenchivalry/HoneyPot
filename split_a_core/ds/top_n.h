#pragma once
// Split A: keep the best N of a stream using a min-heap of size N. Namespace hp::core.
//
// Better(a, b) == true means a ranks ahead of b. The heap's top is the WORST item
// kept, so a new item only has to beat that one to get in.
//
// - offer O(log N), sorted O(N log N), memory O(N).
// - Choosing N of K items costs O(K log N) instead of O(K log K) for a full sort.
#include <cstddef>
#include <utility>
#include <vector>

#include "ds/min_heap.h"

namespace hp {
namespace core {

template <typename T, typename Better>
class TopN {
public:
    explicit TopN(std::size_t n, Better better = Better())
        : n_(n), better_(better), heap_(WorstFirst{better}) {}

    std::size_t size() const { return heap_.size(); }
    std::size_t capacity() const { return n_; }

    void offer(const T& v) {
        if (n_ == 0) return;
        if (heap_.size() < n_) {
            heap_.push(v);
        } else if (better_(v, heap_.top())) {
            heap_.pop();
            heap_.push(v);
        }
    }

    // The kept items, best first. Works on a copy, so offers can continue afterwards.
    std::vector<T> sorted() const {
        MinHeap<T, WorstFirst> h = heap_;
        std::vector<T> out(h.size());
        for (std::size_t i = out.size(); i > 0; --i) {
            out[i - 1] = h.top();
            h.pop();
        }
        return out;
    }

private:
    struct WorstFirst {
        Better better;
        bool operator()(const T& a, const T& b) const { return better(b, a); }
    };

    std::size_t n_;
    Better better_;
    MinHeap<T, WorstFirst> heap_;
};

}  // namespace core
}  // namespace hp
