#pragma once
#include <ostream>
#include <vector>

#include "common/interfaces.h"

namespace hp {

struct NullSink : ILogSink {
    void write(const LogRecord&) override {}
};

// One JSON object per line; this is what the dashboard tails.
class JsonlSink : public ILogSink {
public:
    explicit JsonlSink(std::ostream& os) : os_(os) {}
    void write(const LogRecord& r) override { os_ << r.to_json() << '\n'; }

private:
    std::ostream& os_;
};

// Keeps records in memory so tests can assert on them.
struct VectorSink : ILogSink {
    std::vector<LogRecord> records;
    void write(const LogRecord& r) override { records.push_back(r); }
};

}  // namespace hp
