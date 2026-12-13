#pragma once
// Split A: recency-ordered map, "LRU list" (DSA W3, W14). Namespace hp::core.
//
// A hash table plus a doubly linked list, the textbook LRU layout:
//   * the hash table maps key -> node index           (O(1) lookup)
//   * the list orders nodes by recency of last touch  (O(1) move-to-front,
//     O(1) access to the least recently touched entry)
// Nodes live in one vector and link by 32-bit index (no per-node allocation,
// no pointers to invalidate); erased nodes go on a free list and are reused.
//
// Used by the engine for the sliding port-sweep window (value = last time the
// port was seen, so expired ports are popped from the old end) and, next, to cap
// the number of tracked sources.
//
// - touch / find / erase / pop_oldest / oldest_*: O(1) expected.
// - touch(key, v) inserts or updates AND makes the key the most recent.
// - find() does not change recency.
// - K needs operator== and a hasher; K and V must be copy-constructible.
// - Not copyable. Movable; a moved-from list may only be destroyed or assigned to.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <utility>
#include <vector>

#include "ds/hash_chaining.h"

namespace hp {
namespace core {

template <typename K, typename V, typename Hash = std::hash<K>>
class LruList {
    static constexpr std::uint32_t kNil = 0xFFFFFFFFu;
    struct Node {
        K key;
        V value;
        std::uint32_t prev;  // towards the newest
        std::uint32_t next;  // towards the oldest
    };

public:
    explicit LruList(std::size_t initial_buckets = 8) : index_(initial_buckets) {}

    std::size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    bool contains(const K& key) const { return index_.contains(key); }
    // Rough memory use: node array, free list and the hash index.
    std::size_t approx_bytes() const {
        return nodes_.capacity() * sizeof(Node) + free_.capacity() * sizeof(std::uint32_t) +
               index_.approx_bytes();
    }

    // Inserts key or overwrites its value, and makes it the most recent.
    // Returns true if the key is new.
    bool touch(const K& key, V value) {
        if (std::uint32_t* slot = index_.find(key)) {
            const std::uint32_t i = *slot;
            nodes_[i].value = std::move(value);
            if (head_ != i) {
                unlink(i);
                link_front(i);
            }
            return false;
        }
        std::uint32_t i;
        if (!free_.empty()) {
            i = free_.back();
            free_.pop_back();
            nodes_[i] = Node{key, std::move(value), kNil, kNil};
        } else {
            i = static_cast<std::uint32_t>(nodes_.size());
            nodes_.push_back(Node{key, std::move(value), kNil, kNil});
        }
        index_.insert_or_assign(key, i);
        link_front(i);
        ++size_;
        return true;
    }

    // nullptr if absent. Does not change recency.
    V* find(const K& key) {
        std::uint32_t* slot = index_.find(key);
        return slot ? &nodes_[*slot].value : nullptr;
    }

    bool erase(const K& key) {
        std::uint32_t* slot = index_.find(key);
        if (slot == nullptr) return false;
        const std::uint32_t i = *slot;  // read before erase: erase may move table entries
        index_.erase(key);
        unlink(i);
        free_.push_back(i);
        --size_;
        return true;
    }

    // The least recently touched entry. Throws if empty.
    const K& oldest_key() const { return nodes_[oldest()].key; }
    const V& oldest_value() const { return nodes_[oldest()].value; }

    void pop_oldest() {
        const std::uint32_t i = oldest();
        const K key = nodes_[i].key;  // copy: erase below destroys nothing, but index_ needs it
        index_.erase(key);
        unlink(i);
        free_.push_back(i);
        --size_;
    }

    void clear() {
        nodes_.clear();
        free_.clear();
        index_.clear();
        head_ = tail_ = kNil;
        size_ = 0;
    }

private:
    std::uint32_t oldest() const {
        if (tail_ == kNil) throw std::out_of_range("LruList is empty");
        return tail_;
    }
    void unlink(std::uint32_t i) {
        const std::uint32_t p = nodes_[i].prev, n = nodes_[i].next;
        if (p != kNil) nodes_[p].next = n; else head_ = n;
        if (n != kNil) nodes_[n].prev = p; else tail_ = p;
    }
    void link_front(std::uint32_t i) {
        nodes_[i].prev = kNil;
        nodes_[i].next = head_;
        if (head_ != kNil) nodes_[head_].prev = i;
        head_ = i;
        if (tail_ == kNil) tail_ = i;
    }

    std::vector<Node> nodes_;
    std::vector<std::uint32_t> free_;
    ChainedHashTable<K, std::uint32_t, Hash> index_;
    std::uint32_t head_ = kNil;  // most recent
    std::uint32_t tail_ = kNil;  // least recent
    std::size_t size_ = 0;
};

}  // namespace core
}  // namespace hp
