#pragma once
// Split A: shared helpers for the hash tables. Namespace hp::core.
#include <cstddef>
#include <cstdint>

namespace hp {
namespace core {

// 64-bit finalizer (MurmurHash3 fmix64). Both tables use power-of-two sizes and
// index with a bit mask, which only looks at the LOW bits of the hash. std::hash
// on integers is the identity in libstdc++, so strided keys (e.g. every IP ending
// in .0) would all land in a few buckets. Mixing first spreads them out and makes
// the tables behave the same on GCC and MSVC.
inline std::uint64_t mix_hash(std::uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

}  // namespace core
}  // namespace hp
