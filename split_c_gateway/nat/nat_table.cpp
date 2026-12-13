#include "nat/nat_table.h"

namespace hp {
namespace gw {

NatEntry& NatTable::add(const NatEntry& e) {
    NatEntry& slot = entries_[key(e.client, e.client_port, e.dport)];
    slot = e;
    return slot;
}

NatEntry* NatTable::find(std::uint64_t k) {
    auto it = entries_.find(k);
    return it == entries_.end() ? nullptr : &it->second;
}

void NatTable::remove(std::uint64_t k) { entries_.erase(k); }

void NatTable::touch(std::uint64_t k, TimeUs now, std::uint64_t in, std::uint64_t out) {
    NatEntry* e = find(k);
    if (e == nullptr) return;
    if (now > e->last_seen) e->last_seen = now;
    e->bytes_in += in;
    e->bytes_out += out;
}

std::vector<std::uint64_t> NatTable::find_idle(TimeUs now, TimeUs idle) const {
    std::vector<std::uint64_t> out;
    for (const auto& kv : entries_) {
        if (now > kv.second.last_seen && now - kv.second.last_seen > idle) out.push_back(kv.first);
    }
    return out;
}

void NatTable::remember(const Decision& d, TimeUs now) {
    const bool strict = d.action == Action::REDIRECT || d.action == Action::BLOCK;
    // expires == 0 means "no expiry" (static blocklist); the detector decides those every time
    if (strict && d.expires > now) {
        sticky_[d.src.v] = d;
    } else {
        sticky_.erase(d.src.v);
    }
}

bool NatTable::sticky(Ipv4 src, TimeUs now, Decision& out) {
    auto it = sticky_.find(src.v);
    if (it == sticky_.end()) return false;
    if (it->second.expires <= now) {
        sticky_.erase(it);
        return false;
    }
    out = it->second;
    return true;
}

void NatTable::forget_expired(TimeUs now) {
    for (auto it = sticky_.begin(); it != sticky_.end();) {
        if (it->second.expires <= now)
            it = sticky_.erase(it);
        else
            ++it;
    }
}

}  // namespace gw
}  // namespace hp
