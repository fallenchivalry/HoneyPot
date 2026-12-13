#pragma once
// Split A: hash table with open addressing, linear probing (DSA W14).
// Namespace hp::core.
//
// One flat array of slots, no per-entry allocation. Capacity is a power of two
// and doubles when load would exceed 0.7. Collisions probe the next slot.
//
// Deletion uses BACKWARD SHIFT instead of tombstones: after removing a slot,
// later entries in the same probe run are moved back into the hole when their
// home position allows it. So probe lengths never degrade with churn, which
// matters here because sources are constantly added and expired.
//
// - find / insert_or_assign / erase: O(1) expected; cost grows quickly as load
//   approaches 1, hence the 0.7 cap.
// - Pointers from find() are INVALIDATED by any later insert or erase (entries
//   move on growth and on backward shift). Use them immediately.
// - K and V must be default-constructible (empty slots hold default values),
//   K needs operator==.
// - Not copyable or movable.
#include <cstddef>
#include <functional>
#include <utility>
#include <vector>

#include "ds/hash_common.h"

namespace hp {
namespace core {

template <typename K, typename V, typename Hash = std::hash<K>>
class OpenAddressingHashTable {
    struct Slot {
        K key{};
        V value{};
        bool used = false;
    };

public:
    explicit OpenAddressingHashTable(std::size_t initial_capacity = 16, Hash hash = Hash())
        : slots_(round_up_pow2(initial_capacity < 4 ? 4 : initial_capacity)),
          hash_(std::move(hash)) {}
    OpenAddressingHashTable(const OpenAddressingHashTable&) = delete;
    OpenAddressingHashTable& operator=(const OpenAddressingHashTable&) = delete;

    std::size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    std::size_t bucket_count() const { return slots_.size(); }  // same name as chaining
    double load_factor() const { return static_cast<double>(size_) / static_cast<double>(slots_.size()); }
    std::size_t approx_bytes() const { return slots_.size() * sizeof(Slot); }

    // Returns true if newly inserted, false if an existing value was overwritten.
    bool insert_or_assign(K key, V value) {
        std::size_t i = probe(key);
        if (slots_[i].used) {
            slots_[i].value = std::move(value);
            return false;
        }
        if ((size_ + 1) * 10 > slots_.size() * 7) {
            grow(slots_.size() * 2);
            i = probe(key);
        }
        slots_[i].key = std::move(key);
        slots_[i].value = std::move(value);
        slots_[i].used = true;
        ++size_;
        return true;
    }

    V* find(const K& key) {
        const std::size_t i = probe(key);
        return slots_[i].used ? &slots_[i].value : nullptr;
    }
    const V* find(const K& key) const {
        return const_cast<OpenAddressingHashTable*>(this)->find(key);
    }
    bool contains(const K& key) const { return find(key) != nullptr; }

    bool erase(const K& key) {
        std::size_t i = probe(key);
        if (!slots_[i].used) return false;
        const std::size_t mask = slots_.size() - 1;
        // Backward-shift: walk the run after the hole; any entry whose home slot
        // is not strictly inside (i, j] can legally move back into the hole.
        std::size_t j = i;
        for (;;) {
            j = (j + 1) & mask;
            if (!slots_[j].used) break;
            const std::size_t home = home_of(slots_[j].key);
            if (((j - home) & mask) >= ((j - i) & mask)) {
                slots_[i] = std::move(slots_[j]);
                i = j;
            }
        }
        slots_[i] = Slot{};
        --size_;
        return true;
    }

    void clear() {
        for (auto& s : slots_) s = Slot{};
        size_ = 0;
    }

    // Calls f(const K&, V&) for every entry, in unspecified order. Do not
    // insert or erase inside f.
    template <typename F>
    void for_each(F f) {
        for (auto& s : slots_)
            if (s.used) f(s.key, s.value);
    }
    template <typename F>
    void for_each(F f) const {
        for (const auto& s : slots_)
            if (s.used) f(s.key, s.value);
    }

    // Longest run of consecutive used slots, for the report. O(capacity).
    std::size_t max_run_length() const {
        std::size_t best = 0, run = 0;
        for (const auto& s : slots_) {
            run = s.used ? run + 1 : 0;
            if (run > best) best = run;
        }
        return best;
    }

private:
    static std::size_t round_up_pow2(std::size_t n) {
        std::size_t p = 1;
        while (p < n) p <<= 1;
        return p;
    }
    std::size_t home_of(const K& key) const {
        return static_cast<std::size_t>(mix_hash(static_cast<std::uint64_t>(hash_(key)))) &
               (slots_.size() - 1);
    }
    // Index of the slot holding `key`, or of the empty slot where it would go.
    // Terminates because the load cap guarantees at least one empty slot.
    std::size_t probe(const K& key) const {
        const std::size_t mask = slots_.size() - 1;
        std::size_t i = home_of(key);
        while (slots_[i].used && !(slots_[i].key == key)) i = (i + 1) & mask;
        return i;
    }
    void grow(std::size_t new_capacity) {
        std::vector<Slot> old(new_capacity);
        old.swap(slots_);
        for (auto& s : old) {
            if (!s.used) continue;
            const std::size_t i = probe(s.key);  // empty slot in the new array
            slots_[i] = std::move(s);
        }
    }

    std::vector<Slot> slots_;
    std::size_t size_ = 0;
    Hash hash_;
};

}  // namespace core
}  // namespace hp
