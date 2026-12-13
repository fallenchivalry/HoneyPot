#pragma once
// Split A: binary trie over IPv4 prefixes with longest-prefix match (DSA W6;
// the same structure a router uses for CIDR routing, CN W10-12). Namespace hp::core.
//
// Each trie level consumes one address bit, most significant first, so a prefix
// of length L lives at depth L. A node may hold a value ("a rule ends here").
// Lookup walks at most 32 nodes along the address's bits and remembers the
// deepest node holding a value: that is the longest matching prefix.
//
// - insert / erase / find_exact / longest_match: O(W) = at most 32 steps,
//   independent of the number of rules. The linear baseline (linear_acl.h) is O(n).
// - Memory: at most 32 nodes per rule, usually far fewer since prefixes share
//   their upper bits. No path compression (a Patricia trie would cut memory and
//   depth; note it in the report as the next step).
// - Prefixes are normalized: host bits beyond `len` are ignored, so
//   10.1.2.77/24 is the same rule as 10.1.2.0/24.
// - Nodes live in one vector, linked by 32-bit index; erase prunes branches
//   that no longer lead to a rule and recycles their nodes.
// - Addresses are host byte order (Ipv4::v): 10.0.0.1 is 0x0A000001.
// - V must be default-constructible and copy/move-assignable.
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

namespace hp {
namespace core {

template <typename V>
class PrefixTrie {
    static constexpr std::uint32_t kNil = 0xFFFFFFFFu;
    struct Node {
        std::uint32_t child[2] = {kNil, kNil};
        V value{};
        bool has_value = false;
    };

public:
    PrefixTrie() { nodes_.emplace_back(); }  // node 0 is the root (the /0 prefix)

    std::size_t size() const { return rules_; }  // number of rules (prefixes)
    bool empty() const { return rules_ == 0; }
    std::size_t node_count() const { return nodes_.size() - free_.size(); }
    std::size_t approx_bytes() const { return nodes_.size() * sizeof(Node); }

    // Returns true if the prefix is new, false if its value was overwritten.
    bool insert(std::uint32_t prefix, unsigned len, V value) {
        check_len(len);
        prefix &= mask(len);
        std::uint32_t cur = 0;
        for (unsigned i = 0; i < len; ++i) {
            const unsigned bit = (prefix >> (31 - i)) & 1u;
            std::uint32_t next = nodes_[cur].child[bit];
            if (next == kNil) {
                next = alloc();
                nodes_[cur].child[bit] = next;  // alloc may reallocate nodes_: index, not pointer
            }
            cur = next;
        }
        const bool fresh = !nodes_[cur].has_value;
        nodes_[cur].value = std::move(value);
        nodes_[cur].has_value = true;
        if (fresh) ++rules_;
        return fresh;
    }

    // Removes exactly this prefix. Returns false if it was not present.
    bool erase(std::uint32_t prefix, unsigned len) {
        check_len(len);
        prefix &= mask(len);
        std::uint32_t path[33];
        path[0] = 0;
        std::uint32_t cur = 0;
        for (unsigned i = 0; i < len; ++i) {
            const std::uint32_t next = nodes_[cur].child[(prefix >> (31 - i)) & 1u];
            if (next == kNil) return false;
            cur = next;
            path[i + 1] = cur;
        }
        if (!nodes_[cur].has_value) return false;
        nodes_[cur].has_value = false;
        nodes_[cur].value = V{};
        --rules_;
        // Prune upwards while a node holds no rule and has no children.
        for (unsigned d = len; d > 0; --d) {
            Node& n = nodes_[path[d]];
            if (n.has_value || n.child[0] != kNil || n.child[1] != kNil) break;
            nodes_[path[d - 1]].child[(prefix >> (31 - (d - 1))) & 1u] = kNil;
            n = Node{};
            free_.push_back(path[d]);
        }
        return true;
    }

    // The value stored for exactly this prefix, or nullptr.
    const V* find_exact(std::uint32_t prefix, unsigned len) const {
        check_len(len);
        prefix &= mask(len);
        std::uint32_t cur = 0;
        for (unsigned i = 0; i < len; ++i) {
            cur = nodes_[cur].child[(prefix >> (31 - i)) & 1u];
            if (cur == kNil) return nullptr;
        }
        return nodes_[cur].has_value ? &nodes_[cur].value : nullptr;
    }

    // Value of the longest prefix containing addr, or nullptr if none does.
    // If matched_len is given it receives that prefix's length.
    const V* longest_match(std::uint32_t addr, unsigned* matched_len = nullptr) const {
        const V* best = nullptr;
        unsigned best_len = 0;
        std::uint32_t cur = 0;
        if (nodes_[0].has_value) best = &nodes_[0].value;
        for (unsigned i = 0; i < 32; ++i) {
            cur = nodes_[cur].child[(addr >> (31 - i)) & 1u];
            if (cur == kNil) break;
            if (nodes_[cur].has_value) {
                best = &nodes_[cur].value;
                best_len = i + 1;
            }
        }
        if (best != nullptr && matched_len != nullptr) *matched_len = best_len;
        return best;
    }

    void clear() {
        nodes_.clear();
        free_.clear();
        nodes_.emplace_back();
        rules_ = 0;
    }

private:
    static std::uint32_t mask(unsigned len) { return len == 0 ? 0u : (0xFFFFFFFFu << (32 - len)); }
    static void check_len(unsigned len) {
        if (len > 32) throw std::invalid_argument("prefix length must be 0..32");
    }
    std::uint32_t alloc() {
        if (!free_.empty()) {
            const std::uint32_t i = free_.back();
            free_.pop_back();
            nodes_[i] = Node{};
            return i;
        }
        nodes_.emplace_back();
        return static_cast<std::uint32_t>(nodes_.size() - 1);
    }

    std::vector<Node> nodes_;
    std::vector<std::uint32_t> free_;
    std::size_t rules_ = 0;
};

}  // namespace core
}  // namespace hp
