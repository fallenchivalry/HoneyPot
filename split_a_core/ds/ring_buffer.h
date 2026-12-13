#pragma once
// Split A: fixed-capacity circular buffer (DSA W4). Namespace hp::core.
//
// Used by the engine for sliding-window counters (SYNs, failed logins per
// source): push each timestamp, pop expired ones from the front.
//
// - Capacity is fixed at construction; storage is one contiguous array.
// - push_back on a full buffer overwrites the oldest element (and says so).
// - Index 0 is the OLDEST element, size()-1 the newest.
// - push_back, pop_front, front, back, operator[]: all O(1).
// - T must be default-constructible and copy/move-assignable (slots are
//   pre-constructed; popped slots are not destroyed until overwritten).
#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

namespace hp {
namespace core {

template <typename T>
class RingBuffer {
public:
    explicit RingBuffer(std::size_t capacity) : data_(capacity) {
        if (capacity == 0) throw std::invalid_argument("RingBuffer capacity must be > 0");
    }

    std::size_t size() const { return size_; }
    std::size_t capacity() const { return data_.size(); }
    bool empty() const { return size_ == 0; }
    bool full() const { return size_ == data_.size(); }

    // Appends v as the newest element. Returns true if the oldest element had
    // to be overwritten to make room.
    bool push_back(T v) {
        const bool overwrote = full();
        if (overwrote) {
            head_ = next(head_);  // drop oldest
        } else {
            ++size_;
        }
        data_[physical(size_ - 1)] = std::move(v);
        return overwrote;
    }

    // Removes the oldest element. Precondition: !empty().
    void pop_front() {
        check_nonempty();
        head_ = next(head_);
        --size_;
    }

    T& front() { check_nonempty(); return data_[head_]; }
    const T& front() const { check_nonempty(); return data_[head_]; }
    T& back() { check_nonempty(); return data_[physical(size_ - 1)]; }
    const T& back() const { check_nonempty(); return data_[physical(size_ - 1)]; }

    // i = 0 is the oldest. Bounds-checked.
    T& operator[](std::size_t i) { check_index(i); return data_[physical(i)]; }
    const T& operator[](std::size_t i) const { check_index(i); return data_[physical(i)]; }

    void clear() {
        head_ = 0;
        size_ = 0;
    }

private:
    std::size_t next(std::size_t i) const { return (i + 1 == data_.size()) ? 0 : i + 1; }
    std::size_t physical(std::size_t logical) const { return (head_ + logical) % data_.size(); }
    void check_nonempty() const {
        if (size_ == 0) throw std::out_of_range("RingBuffer is empty");
    }
    void check_index(std::size_t i) const {
        if (i >= size_) throw std::out_of_range("RingBuffer index out of range");
    }

    std::vector<T> data_;
    std::size_t head_ = 0;  // physical index of the oldest element
    std::size_t size_ = 0;
};

}  // namespace core
}  // namespace hp
