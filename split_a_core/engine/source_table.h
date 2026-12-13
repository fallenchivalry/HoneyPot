#pragma once
// Split A: per-source state table (source IP -> SourceState). Namespace hp::core.
//
// Two layers:
//   index_ : HashTable<Ipv4, uint32_t>  maps a source IP to a slot number.
//   pool_  : std::deque<SourceState>    holds the states, addressed by slot.
//
// Why not store SourceState directly in the hash table? Open addressing keeps
// empty slots default-constructed, and a SourceState owns ring buffers: every
// EMPTY slot would allocate memory. With the indirection the hash table holds
// only 4-byte values, so both HashMode::Chaining and HashMode::OpenAddressing
// work with the same SourceTable, and the benchmarks compare the table designs
// fairly. A deque never moves its elements on growth, so a SourceState&
// stays valid until that source is erased (erase also invalidates it, and the
// slot is reused by the next new source).
//
// Cost: find / get_or_create / erase are one hash lookup plus O(1) deque
// indexing, so O(1) expected. Memory is the high-water mark of tracked sources
// (freed slots are reused, not returned); the LRU cap bounds that mark.
#include <cstddef>
#include <cstdint>
#include <deque>
#include <vector>

#include "ds/hash_table.h"
#include "engine/source_state.h"

namespace hp {
namespace core {

template <HashMode Mode = HashMode::Chaining>
class SourceTable {
public:
    explicit SourceTable(SourceConfig cfg = SourceConfig()) : cfg_(cfg) {}

    std::size_t size() const { return index_.size(); }
    bool empty() const { return index_.empty(); }
    const SourceConfig& config() const { return cfg_; }

    // nullptr if the source is not tracked.
    SourceState* find(Ipv4 src) {
        std::uint32_t* slot = index_.find(src);
        return slot ? &pool_[*slot] : nullptr;
    }
    const SourceState* find(Ipv4 src) const {
        const std::uint32_t* slot = index_.find(src);
        return slot ? &pool_[*slot] : nullptr;
    }
    bool contains(Ipv4 src) const { return index_.contains(src); }

    // Returns the existing state, or creates a fresh one with first_seen = now.
    SourceState& get_or_create(Ipv4 src, TimeUs now) {
        if (std::uint32_t* slot = index_.find(src)) return pool_[*slot];
        std::uint32_t slot;
        if (!free_.empty()) {
            slot = free_.back();
            free_.pop_back();
            pool_[slot] = SourceState(src, now, cfg_);  // reset a recycled slot
        } else {
            slot = static_cast<std::uint32_t>(pool_.size());
            pool_.emplace_back(src, now, cfg_);
        }
        index_.insert_or_assign(src, slot);
        return pool_[slot];
    }

    bool erase(Ipv4 src) {
        std::uint32_t* slot = index_.find(src);
        if (slot == nullptr) return false;
        free_.push_back(*slot);  // read before erase: erase may move table entries
        index_.erase(src);
        return true;
    }

    // Calls f(SourceState&) for every tracked source, in unspecified order. Do
    // not create or erase sources inside f.
    template <typename F>
    void for_each(F f) {
        index_.for_each([&](const Ipv4&, std::uint32_t& slot) { f(pool_[slot]); });
    }

    // Slots ever allocated (live + recyclable). For tests and the report.
    std::size_t slots_allocated() const { return pool_.size(); }

    // Rough memory use for the benchmarks: hash index + states + their ring
    // buffers. Excludes allocator bookkeeping.
    std::size_t approx_bytes() const {
        const std::size_t per_state =
            sizeof(SourceState) + (cfg_.syn_capacity + cfg_.auth_capacity) * sizeof(TimeUs);
        return index_.approx_bytes() + pool_.size() * per_state +
               free_.capacity() * sizeof(std::uint32_t);
    }

private:
    SourceConfig cfg_;
    HashTable<Ipv4, std::uint32_t, Ipv4Hash, Mode> index_;
    std::deque<SourceState> pool_;
    std::vector<std::uint32_t> free_;  // recyclable slots in pool_
};

}  // namespace core
}  // namespace hp
