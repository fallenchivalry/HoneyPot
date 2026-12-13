#pragma once
// The whole integration, in one function: source -> detector -> log.
#include <cstdint>
#include <functional>

#include "common/interfaces.h"

namespace hp {

struct PipelineStats {
    std::uint64_t events = 0;
    std::uint64_t flagged = 0;  // decisions other than ALLOW
    TimeUs last_ts = 0;         // timestamp of the last event (time to stamp the final stat record)
};

// Periodic "stat" records for the dashboard counters. The detector has no sink of its own, so
// whoever drives the loop polls this. poll(now) is cheap and may be called as often as you like
// (replay: once per event; gateway: once per poll-loop pass, even when no events arrive).
// `emit(now)` runs at most once per `interval` of pipeline time; the first poll only arms it.
class Heartbeat {
public:
    Heartbeat(TimeUs interval, std::function<void(TimeUs)> emit)
        : interval_(interval), emit_(std::move(emit)) {}
    void poll(TimeUs now) {
        if (!emit_ || interval_ == 0) return;
        if (!armed_) {
            armed_ = true;
            next_ = now + interval_;
        } else if (now >= next_) {
            emit_(now);
            emitted_ = true;
            last_emit_ = now;
            next_ = now + interval_;
        }
    }
    void flush(TimeUs now) {  // one last record at the end of a run (not a duplicate of the last one)
        if (emit_ && !(emitted_ && last_emit_ == now)) emit_(now);
    }

private:
    TimeUs interval_;
    std::function<void(TimeUs)> emit_;
    bool armed_ = false;
    bool emitted_ = false;
    TimeUs next_ = 0;
    TimeUs last_emit_ = 0;
};

inline PipelineStats run_pipeline(IEventSource& source, IDetector& detector, ILogSink& sink,
                                  Heartbeat* heartbeat = nullptr) {
    PipelineStats stats;
    Event e;
    TimeUs last = 0;
    while (source.next(e)) {
        ++stats.events;
        sink.write(to_log(e));
        const Decision d = detector.on_event(e);
        if (d.action != Action::ALLOW) {
            ++stats.flagged;
            sink.write(to_log(d, e.ts));
        }
        last = e.ts;
        if (heartbeat != nullptr) heartbeat->poll(e.ts);
    }
    detector.tick(last);
    stats.last_ts = last;
    if (heartbeat != nullptr) heartbeat->flush(last);
    return stats;
}

}  // namespace hp
