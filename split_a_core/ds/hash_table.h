#pragma once
// Split A: the switchable hash table (DSA W14). Namespace hp::core.
//
// Three implementations share one interface (insert_or_assign, find, contains,
// erase, size, empty, clear, for_each, bucket_count, load_factor, approx_bytes),
// so the engine's SourceTable picks one at compile time:
//
//   HashTable<Ipv4, SourceState, Ipv4Hash>                          // chaining (default)
//   HashTable<Ipv4, SourceState, Ipv4Hash, HashMode::OpenAddressing>
//   HashTable<Ipv4, SourceState, Ipv4Hash, HashMode::Std>           // std::unordered_map baseline
//
// Benchmarks instantiate all three.
#include <functional>
#include <type_traits>

#include "ds/hash_chaining.h"
#include "ds/hash_open.h"
#include "ds/hash_std.h"

namespace hp {
namespace core {

enum class HashMode { Chaining, OpenAddressing, Std };

namespace detail {
template <HashMode Mode, typename K, typename V, typename Hash>
struct HashTableSelect;
template <typename K, typename V, typename Hash>
struct HashTableSelect<HashMode::Chaining, K, V, Hash> { using type = ChainedHashTable<K, V, Hash>; };
template <typename K, typename V, typename Hash>
struct HashTableSelect<HashMode::OpenAddressing, K, V, Hash> { using type = OpenAddressingHashTable<K, V, Hash>; };
template <typename K, typename V, typename Hash>
struct HashTableSelect<HashMode::Std, K, V, Hash> { using type = StdHashTable<K, V, Hash>; };
}  // namespace detail

template <typename K, typename V, typename Hash = std::hash<K>,
          HashMode Mode = HashMode::Chaining>
using HashTable = typename detail::HashTableSelect<Mode, K, V, Hash>::type;

}  // namespace core
}  // namespace hp
