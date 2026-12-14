#pragma once
// Split A: Core. Namespace hp::core. Implements IDetector (engine) and owns the
// hand-written data structures. The engine lives in engine/, the structures in ds/.
namespace hp {
namespace core {

const char* version();

// Structures (ds/): hash_table.h (chaining, open addressing, std baseline), min_heap.h,
// ring_buffer.h + sliding_window.h, lru.h, prefix_trie.h (+ linear_acl.h baseline), top_n.h.
// Engine (engine/): engine.h (class Engine : public IDetector), source_table.h, acl.h, top_report.h.
// The plan's AVL port set was replaced by an LRU list ordered by recency: it gives the sliding
// sweep window directly (pop the oldest port once it leaves the window), see source_state.h.
// A second list of the same kind over a minutes-long window catches slow sweeps (core.slow_sweep_*).

}  // namespace core
}  // namespace hp
