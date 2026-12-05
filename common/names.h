#pragma once
// hp contract v1 -- FROZEN (see README). Enum names used in the JSONL log.
#include "common/decision.h"
#include "common/event.h"

namespace hp {

inline const char* to_string(Proto p) {
    switch (p) {
        case Proto::OTHER: return "OTHER";
        case Proto::ICMP: return "ICMP";
        case Proto::TCP: return "TCP";
        case Proto::UDP: return "UDP";
    }
    return "?";
}

inline const char* to_string(EventKind k) {
    switch (k) {
        case EventKind::PACKET: return "PACKET";
        case EventKind::CONN_OPEN: return "CONN_OPEN";
        case EventKind::CONN_CLOSE: return "CONN_CLOSE";
        case EventKind::AUTH_ATTEMPT: return "AUTH_ATTEMPT";
        case EventKind::PAYLOAD_HINT: return "PAYLOAD_HINT";
    }
    return "?";
}

inline const char* to_string(ScanHint h) {
    switch (h) {
        case ScanHint::NONE: return "NONE";
        case ScanHint::SYN_ONLY: return "SYN_ONLY";
        case ScanHint::CONNECT: return "CONNECT";
        case ScanHint::FIN: return "FIN";
        case ScanHint::NULL_SCAN: return "NULL_SCAN";
        case ScanHint::XMAS: return "XMAS";
        case ScanHint::ACK: return "ACK";
        case ScanHint::UDP_PROBE: return "UDP_PROBE";
        case ScanHint::ICMP_SWEEP: return "ICMP_SWEEP";
        case ScanHint::MALFORMED: return "MALFORMED";
    }
    return "?";
}

inline const char* to_string(Action a) {
    switch (a) {
        case Action::ALLOW: return "ALLOW";
        case Action::WATCH: return "WATCH";
        case Action::REDIRECT: return "REDIRECT";
        case Action::BLOCK: return "BLOCK";
    }
    return "?";
}

inline const char* to_string(Reason r) {
    switch (r) {
        case Reason::NONE: return "NONE";
        case Reason::PORT_SWEEP: return "PORT_SWEEP";
        case Reason::SYN_RATE: return "SYN_RATE";
        case Reason::TRAP_HIT: return "TRAP_HIT";
        case Reason::BAD_FLAGS: return "BAD_FLAGS";
        case Reason::BRUTE_FORCE: return "BRUTE_FORCE";
        case Reason::ACL_BLOCK: return "ACL_BLOCK";
        case Reason::ACL_ALLOW: return "ACL_ALLOW";
    }
    return "?";
}

}  // namespace hp
