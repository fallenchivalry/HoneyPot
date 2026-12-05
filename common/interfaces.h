#pragma once
// hp contract v1 -- FROZEN (see README).
// The only four interfaces the splits share. Single-threaded by contract.
#include "common/decision.h"
#include "common/event.h"
#include "common/log.h"
#include "common/types.h"

namespace hp {

// All logic reads time from here (or from Event::ts), never from std::chrono.
struct IClock {
    virtual TimeUs now() = 0;
    virtual ~IClock() = default;
};

// Produces events until exhausted. Returns false at end of stream.
struct IEventSource {
    virtual bool next(Event& out) = 0;
    virtual ~IEventSource() = default;
};

// Split A implements this. on_event is called once per event, in time order.
struct IDetector {
    virtual Decision on_event(const Event& e) = 0;
    virtual void tick(TimeUs now) = 0;  // housekeeping: expiry, decay
    virtual ~IDetector() = default;
};

struct ILogSink {
    virtual void write(const LogRecord& r) = 0;
    virtual ~ILogSink() = default;
};

}  // namespace hp
