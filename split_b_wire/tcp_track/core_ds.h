#pragma once
// The containers seam (README, HP_OWN_DS): run the flow tracker on Split A's own data structures.
// This is the only file in Split B that includes Split A; it is used only when hp_wire is built
// with HP_OWN_DS (CMake option), which also links hp_core. With the option off, Split B builds
// alone on std containers, as rule 7 requires.
#include <cstddef>
#include <functional>

#include "ds/hash_table.h"
#include "ds/min_heap.h"
#include "tcp_track/tracker.h"

namespace hp {
namespace wire {

// The four methods FlowTracker needs, on hp::core::HashTable in any of its modes.
template <core::HashMode Mode = core::HashMode::Chaining>
class CoreFlowTable {
public:
    Flow* find(const FlowKey& k) { return t_.find(k); }
    Flow* insert(const FlowKey& k, const Flow& f) {
        t_.insert_or_assign(k, f);
        return t_.find(k);  // re-find: open addressing may have moved entries while growing
    }
    bool erase(const FlowKey& k) { return t_.erase(k); }
    std::size_t size() const { return t_.size(); }

private:
    core::HashTable<FlowKey, Flow, FlowKeyHash, Mode> t_;
};

// hp::core::MinHeap with its default std::less: the smallest element is on top.
template <class T>
using CoreMinHeap = core::MinHeap<T>;

using CoreTracker = FlowTracker<CoreFlowTable<>, CoreMinHeap>;

}  // namespace wire
}  // namespace hp
