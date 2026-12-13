#pragma once
// Split A: the baseline for the prefix trie. Namespace hp::core.
//
// The obvious ACL: a vector of (prefix, length, value) scanned from the front on
// every lookup. Same interface as PrefixTrie, so tests and benchmarks can swap
// them. Lookup is O(n) in the number of rules; the benchmark (10, 100, 1,000 and
// 10,000 rules) shows where the trie's fixed O(32) walk wins.
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

namespace hp {
namespace core {

template <typename V>
class LinearPrefixList {
    struct Entry {
        std::uint32_t prefix;
        unsigned len;
        V value;
    };

public:
    std::size_t size() const { return rules_.size(); }
    bool empty() const { return rules_.empty(); }
    std::size_t approx_bytes() const { return rules_.capacity() * sizeof(Entry); }

    bool insert(std::uint32_t prefix, unsigned len, V value) {
        check_len(len);
        prefix &= mask(len);
        for (Entry& e : rules_) {
            if (e.prefix == prefix && e.len == len) {
                e.value = std::move(value);
                return false;
            }
        }
        rules_.push_back(Entry{prefix, len, std::move(value)});
        return true;
    }

    bool erase(std::uint32_t prefix, unsigned len) {
        check_len(len);
        prefix &= mask(len);
        for (std::size_t i = 0; i < rules_.size(); ++i) {
            if (rules_[i].prefix == prefix && rules_[i].len == len) {
                rules_[i] = std::move(rules_.back());
                rules_.pop_back();
                return true;
            }
        }
        return false;
    }

    const V* find_exact(std::uint32_t prefix, unsigned len) const {
        check_len(len);
        prefix &= mask(len);
        for (const Entry& e : rules_)
            if (e.prefix == prefix && e.len == len) return &e.value;
        return nullptr;
    }

    const V* longest_match(std::uint32_t addr, unsigned* matched_len = nullptr) const {
        const Entry* best = nullptr;
        for (const Entry& e : rules_)
            if ((addr & mask(e.len)) == e.prefix && (best == nullptr || e.len > best->len)) best = &e;
        if (best == nullptr) return nullptr;
        if (matched_len != nullptr) *matched_len = best->len;
        return &best->value;
    }

    void clear() { rules_.clear(); }

private:
    static std::uint32_t mask(unsigned len) { return len == 0 ? 0u : (0xFFFFFFFFu << (32 - len)); }
    static void check_len(unsigned len) {
        if (len > 32) throw std::invalid_argument("prefix length must be 0..32");
    }
    std::vector<Entry> rules_;
};

}  // namespace core
}  // namespace hp
