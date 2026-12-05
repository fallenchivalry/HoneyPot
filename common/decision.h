#pragma once
// hp contract v1 -- FROZEN (see README).
#include <cstdint>

#include "common/types.h"

namespace hp {

enum class Action : std::uint8_t {
    ALLOW = 0,     // forward to the real service
    WATCH = 1,     // forward to the real service, but keep a close eye
    REDIRECT = 2,  // send to the decoy
    BLOCK = 3      // drop / reset
};

enum class Reason : std::uint8_t {
    NONE = 0,
    PORT_SWEEP = 1,
    SYN_RATE = 2,
    TRAP_HIT = 3,
    BAD_FLAGS = 4,
    BRUTE_FORCE = 5,
    ACL_BLOCK = 6,
    ACL_ALLOW = 7
};

struct Decision {
    Ipv4 src{};
    Action action = Action::ALLOW;
    Reason reason = Reason::NONE;
    std::uint16_t score = 0;
    TimeUs expires = 0;  // 0 = no expiry
};

}  // namespace hp
