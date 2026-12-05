#pragma once
// The whole integration, in one function: source -> detector -> log.
#include <cstdint>

#include "common/interfaces.h"

namespace hp {

struct PipelineStats {
    std::uint64_t events = 0;
    std::uint64_t flagged = 0;  // decisions other than ALLOW
};

inline PipelineStats run_pipeline(IEventSource& source, IDetector& detector, ILogSink& sink) {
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
    }
    detector.tick(last);
    return stats;
}

}  // namespace hp
