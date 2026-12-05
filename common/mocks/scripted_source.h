#pragma once
#include <cstddef>
#include <vector>

#include "common/interfaces.h"

namespace hp {

// Plays back a fixed list of events. Split A develops against this.
class ScriptedSource : public IEventSource {
public:
    ScriptedSource() = default;
    explicit ScriptedSource(std::vector<Event> events) : events_(std::move(events)) {}

    void push(const Event& e) { events_.push_back(e); }
    std::size_t size() const { return events_.size(); }
    void rewind() { pos_ = 0; }

    bool next(Event& out) override {
        if (pos_ >= events_.size()) return false;
        out = events_[pos_++];
        return true;
    }

private:
    std::vector<Event> events_;
    std::size_t pos_ = 0;
};

// Convenience builders for tests and demos.
inline Event make_syn(TimeUs ts, Ipv4 src, Ipv4 dst, std::uint16_t sport, std::uint16_t dport) {
    Event e;
    e.ts = ts;
    e.kind = EventKind::PACKET;
    e.proto = Proto::TCP;
    e.src = src;
    e.dst = dst;
    e.sport = sport;
    e.dport = dport;
    e.tcp_flags = tcpflag::SYN;
    e.hint = ScanHint::SYN_ONLY;
    return e;
}

inline Event make_conn_open(TimeUs ts, Ipv4 src, Ipv4 dst, std::uint16_t sport, std::uint16_t dport) {
    Event e;
    e.ts = ts;
    e.kind = EventKind::CONN_OPEN;
    e.proto = Proto::TCP;
    e.src = src;
    e.dst = dst;
    e.sport = sport;
    e.dport = dport;
    return e;
}

}  // namespace hp
