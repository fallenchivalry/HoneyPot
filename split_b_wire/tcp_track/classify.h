#pragma once
// Stateless scan classification from TCP flags alone. These hints are safe without any flow
// state because legitimate traffic never looks like them.
#include <cstdint>

#include "common/event.h"

namespace hp {
namespace wire {

inline ScanHint classify_tcp_flags(std::uint8_t f) {
    using namespace tcpflag;
    const std::uint8_t xmas = FIN | PSH | URG;
    if ((f & xmas) == xmas) return ScanHint::XMAS;
    if ((f & (SYN | ACK)) == SYN) return ScanHint::SYN_ONLY;  // initial SYN (the tracker decides when to report it)
    if ((f & (FIN | ACK)) == FIN) return ScanHint::FIN;
    if (f == 0) return ScanHint::NULL_SCAN;
    return ScanHint::NONE;
}

}  // namespace wire
}  // namespace hp
