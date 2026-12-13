#pragma once
// Split A: hash table with separate chaining (DSA W14). Namespace hp::core.
//
// Array of buckets, each a singly linked list of nodes. The bucket array is a
// power of two; it doubles when size exceeds bucket_count (load factor > 1.0).
// Rehash relinks existing nodes, it does not reallocate them.
//
// - find / insert_or_assign / erase: O(1) expected, O(n) worst case (all keys
//   in one bucket).
// - Pointers returned by find() stay valid until that key is erased or the
//   table is cleared; growth does NOT move nodes.
// - K needs operator==; K and V need to be move-constructible.
// - Not copyable. Movable: a moved-from table owns nothing and may only be
//   destroyed or assigned to (using it otherwise is undefined).
#include <cstddef>
#include <functional>
#include <memory>
#include <utility>
#include <vector>

#include "ds/hash_common.h"

namespace hp {
namespace core {

template <typename K, typename V, typename Hash = std::hash<K>>
class ChainedHashTable {
    struct Node {
        K key;
        V value;
        std::unique_ptr<Node> next;
        Node(K k, V v) : key(std::move(k)), value(std::move(v)) {}
    };

public:
    explicit ChainedHashTable(std::size_t initial_buckets = 16, Hash hash = Hash())
        : buckets_(round_up_pow2(initial_buckets)), hash_(std::move(hash)) {}
    ~ChainedHashTable() { clear(); }
    ChainedHashTable(const ChainedHashTable&) = delete;
    ChainedHashTable& operator=(const ChainedHashTable&) = delete;
    ChainedHashTable(ChainedHashTable&& o) noexcept
        : buckets_(std::move(o.buckets_)), size_(o.size_), hash_(std::move(o.hash_)) {
        o.buckets_.clear();
        o.size_ = 0;
    }
    ChainedHashTable& operator=(ChainedHashTable&& o) noexcept {
        if (this != &o) {
            clear();
            buckets_ = std::move(o.buckets_);
            size_ = o.size_;
            hash_ = std::move(o.hash_);
            o.buckets_.clear();
            o.size_ = 0;
        }
        return *this;
    }

    std::size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    std::size_t bucket_count() const { return buckets_.size(); }
    double load_factor() const { return static_cast<double>(size_) / static_cast<double>(buckets_.size()); }

    // Rough memory use for the benchmarks: bucket array plus node payloads.
    // Excludes allocator bookkeeping, which is why chaining looks cheaper than
    // it really is; say so in the report.
    std::size_t approx_bytes() const {
        return buckets_.size() * sizeof(std::unique_ptr<Node>) + size_ * sizeof(Node);
    }

    // Returns true if the key was newly inserted, false if an existing value
    // was overwritten.
    bool insert_or_assign(K key, V value) {
        std::size_t idx = index_of(key);
        for (Node* n = buckets_[idx].get(); n != nullptr; n = n->next.get()) {
            if (n->key == key) {
                n->value = std::move(value);
                return false;
            }
        }
        if (size_ + 1 > buckets_.size()) {
            rehash(buckets_.size() * 2);
            idx = index_of(key);
        }
        auto node = std::make_unique<Node>(std::move(key), std::move(value));
        node->next = std::move(buckets_[idx]);
        buckets_[idx] = std::move(node);
        ++size_;
        return true;
    }

    // nullptr if absent.
    V* find(const K& key) {
        for (Node* n = buckets_[index_of(key)].get(); n != nullptr; n = n->next.get())
            if (n->key == key) return &n->value;
        return nullptr;
    }
    const V* find(const K& key) const {
        return const_cast<ChainedHashTable*>(this)->find(key);
    }
    bool contains(const K& key) const { return find(key) != nullptr; }

    bool erase(const K& key) {
        std::unique_ptr<Node>* link = &buckets_[index_of(key)];
        while (*link) {
            if ((*link)->key == key) {
                std::unique_ptr<Node> dead = std::move(*link);
                *link = std::move(dead->next);  // dead->next is now null: no recursive free
                --size_;
                return true;
            }
            link = &(*link)->next;
        }
        return false;
    }

    // Frees every node (iteratively, so a long chain cannot overflow the stack).
    void clear() {
        for (auto& head : buckets_) {
            while (head) {
                std::unique_ptr<Node> dead = std::move(head);
                head = std::move(dead->next);
            }
        }
        size_ = 0;
    }

    // Calls f(const K&, V&) for every entry, in unspecified order. Do not
    // insert or erase inside f.
    template <typename F>
    void for_each(F f) {
        for (auto& head : buckets_)
            for (Node* n = head.get(); n != nullptr; n = n->next.get()) f(n->key, n->value);
    }
    template <typename F>
    void for_each(F f) const {
        for (const auto& head : buckets_)
            for (const Node* n = head.get(); n != nullptr; n = n->next.get())
                f(n->key, n->value);
    }

    // Longest chain, for the report's load/collision discussion. O(buckets + n).
    std::size_t max_chain_length() const {
        std::size_t best = 0;
        for (const auto& head : buckets_) {
            std::size_t len = 0;
            for (const Node* n = head.get(); n != nullptr; n = n->next.get()) ++len;
            if (len > best) best = len;
        }
        return best;
    }

private:
    static std::size_t round_up_pow2(std::size_t n) {
        std::size_t p = 1;
        while (p < n) p <<= 1;
        return p;
    }
    std::size_t index_of(const K& key) const {
        return static_cast<std::size_t>(mix_hash(static_cast<std::uint64_t>(hash_(key)))) &
               (buckets_.size() - 1);
    }
    void rehash(std::size_t new_count) {
        std::vector<std::unique_ptr<Node>> fresh(new_count);
        for (auto& head : buckets_) {
            while (head) {
                std::unique_ptr<Node> node = std::move(head);
                head = std::move(node->next);
                const std::size_t idx =
                    static_cast<std::size_t>(mix_hash(static_cast<std::uint64_t>(hash_(node->key)))) &
                    (new_count - 1);
                node->next = std::move(fresh[idx]);
                fresh[idx] = std::move(node);
            }
        }
        buckets_.swap(fresh);
    }

    std::vector<std::unique_ptr<Node>> buckets_;
    std::size_t size_ = 0;
    Hash hash_;
};

}  // namespace core
}  // namespace hp
