#include "nat/nat_table.h"

namespace hp {
namespace gw {

NatEntry& NatTable::add(const NatEntry& e) { return entries_.put(key(e.client, e.client_port, e.dport), e); }

NatEntry* NatTable::find(std::uint64_t k) { return entries_.get(k); }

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
    entries_.for_each([&](std::uint64_t k, const NatEntry& e) {
        if (now > e.last_seen && now - e.last_seen > idle) out.push_back(k);
    });
    return out;
}

void NatTable::remember(const Decision& d, TimeUs now) {
    const bool strict = d.action == Action::REDIRECT || d.action == Action::BLOCK;
    // expires == 0 means "no expiry" (static blocklist); the detector decides those every time
    if (strict && d.expires > now) {
        sticky_.put(d.src.v, d);
    } else {
        sticky_.erase(d.src.v);
    }
}

bool NatTable::sticky(Ipv4 src, TimeUs now, Decision& out) {
    const Decision* d = sticky_.get(src.v);
    if (d == nullptr) return false;
    if (d->expires <= now) {
        sticky_.erase(src.v);
        return false;
    }
    out = *d;
    return true;
}

void NatTable::forget_expired(TimeUs now) {
    std::vector<std::uint32_t> gone;  // collected first: no table may be changed while it is walked
    sticky_.for_each([&](std::uint32_t k, const Decision& d) {
        if (d.expires <= now) gone.push_back(k);
    });
    for (std::uint32_t k : gone) sticky_.erase(k);
}

}  // namespace gw
}  // namespace hp
