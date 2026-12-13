#pragma once
// Split A: std::unordered_map wrapped in the same interface as our own tables.
// Namespace hp::core.
//
// This is the baseline in the benchmarks (the plan compares chaining, open
// addressing and std::unordered_map) and the "std-backed adapter" seam from the
// plan: BasicEngine<HashMode::Std> runs the whole engine on top of it.
#include <cstddef>
#include <functional>
#include <unordered_map>
#include <utility>

namespace hp {
namespace core {

template <typename K, typename V, typename Hash = std::hash<K>>
class StdHashTable {
public:
    std::size_t size() const { return m_.size(); }
    bool empty() const { return m_.empty(); }
    std::size_t bucket_count() const { return m_.bucket_count(); }
    double load_factor() const { return static_cast<double>(m_.load_factor()); }

    // ESTIMATE: bucket array plus one node per entry (payload and next pointer).
    // Excludes allocator bookkeeping, like the other tables' figures.
    std::size_t approx_bytes() const {
        return m_.bucket_count() * sizeof(void*) +
               m_.size() * (sizeof(std::pair<const K, V>) + sizeof(void*));
    }

    bool insert_or_assign(K key, V value) {
        return m_.insert_or_assign(std::move(key), std::move(value)).second;
    }
    V* find(const K& key) {
        auto it = m_.find(key);
        return it == m_.end() ? nullptr : &it->second;
    }
    const V* find(const K& key) const {
        auto it = m_.find(key);
        return it == m_.end() ? nullptr : &it->second;
    }
    bool contains(const K& key) const { return m_.find(key) != m_.end(); }
    bool erase(const K& key) { return m_.erase(key) != 0; }
    void clear() { m_.clear(); }

    template <typename F>
    void for_each(F f) {
        for (auto& kv : m_) f(kv.first, kv.second);
    }
    template <typename F>
    void for_each(F f) const {
        for (const auto& kv : m_) f(kv.first, kv.second);
    }

private:
    std::unordered_map<K, V, Hash> m_;
};

}  // namespace core
}  // namespace hp
