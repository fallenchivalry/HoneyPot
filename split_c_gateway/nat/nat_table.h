#pragma once
// NAT-style table: which client connection was sent where, plus a sticky decision per
// source address. Pure logic (no sockets), time comes in as an argument.
#include <cstdint>
#include <unordered_map>
#include <utility>
#include <vector>

#include "common/decision.h"
#include "common/types.h"

#ifdef HP_OWN_DS
#include "ds/hash_table.h"
#endif

namespace hp {
namespace gw {

// The containers seam (README, HP_OWN_DS): the NAT table's two maps run on std::unordered_map by
// default, or on Split A's hp::core::HashTable (chaining) when built with -DHP_OWN_DS=ON. Both are
// reached only through these five operations, so nothing else in Split C changes.
template <typename K, typename V>
class NatMap {
public:
    V& put(const K& k, const V& v) {
#ifdef HP_OWN_DS
        m_.insert_or_assign(k, v);
        return *m_.find(k);
#else
        V& slot = m_[k];
        slot = v;
        return slot;
#endif
    }
    V* get(const K& k) {
#ifdef HP_OWN_DS
        return m_.find(k);
#else
        auto it = m_.find(k);
        return it == m_.end() ? nullptr : &it->second;
#endif
    }
    void erase(const K& k) { m_.erase(k); }
    std::size_t size() const { return m_.size(); }
    template <typename F>
    void for_each(F f) const {  // f(key, value); must not insert or erase
#ifdef HP_OWN_DS
        m_.for_each([&](const K& k, const V& v) { f(k, v); });
#else
        for (const auto& kv : m_) f(kv.first, kv.second);
#endif
    }

private:
#ifdef HP_OWN_DS
    core::HashTable<K, V> m_;
#else
    std::unordered_map<K, V> m_;
#endif
};

enum class Route : std::uint8_t { REAL, DECOY, DROPPED };

inline const char* route_name(Route r) {
    switch (r) {
        case Route::REAL: return "real";
        case Route::DECOY: return "decoy";
        case Route::DROPPED: return "dropped";
    }
    return "?";
}

struct NatEntry {
    Ipv4 client;                      // who connected
    std::uint16_t client_port = 0;
    std::uint16_t dport = 0;          // the port they asked the gateway for
    Route route = Route::REAL;
    std::uint16_t backend_port = 0;   // where we sent them (real service port, or the decoy's port; 0 = built-in banner decoy)
    TimeUs created = 0;
    TimeUs last_seen = 0;
    std::uint64_t bytes_in = 0;       // client -> backend
    std::uint64_t bytes_out = 0;      // backend -> client
};

class NatTable {
public:
    // The same client port can be used for two different destination ports at once,
    // so the key has all three.
    static std::uint64_t key(Ipv4 client, std::uint16_t client_port, std::uint16_t dport) {
        return (static_cast<std::uint64_t>(client.v) << 32) | (static_cast<std::uint64_t>(client_port) << 16) | dport;
    }

    NatEntry& add(const NatEntry& e);
    NatEntry* find(std::uint64_t k);
    void remove(std::uint64_t k);
    void touch(std::uint64_t k, TimeUs now, std::uint64_t in, std::uint64_t out);
    std::size_t size() const { return entries_.size(); }

    // keys of entries that have not been touched for more than idle microseconds
    std::vector<std::uint64_t> find_idle(TimeUs now, TimeUs idle) const;

    // Sticky decisions. The detector stays the source of truth: we only store its answer
    // (with its own `expires`) so a REDIRECT or BLOCK is not forgotten while the ban lasts.
    void remember(const Decision& d, TimeUs now);
    bool sticky(Ipv4 src, TimeUs now, Decision& out);
    void forget_expired(TimeUs now);
    std::size_t sticky_count() const { return sticky_.size(); }

private:
    NatMap<std::uint64_t, NatEntry> entries_;  // std or hp::core::HashTable, see NatMap
    NatMap<std::uint32_t, Decision> sticky_;
};

}  // namespace gw
}  // namespace hp
