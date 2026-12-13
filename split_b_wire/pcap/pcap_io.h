#pragma once
// Classic libpcap files (not pcapng). Reader handles both byte orders and both
// microsecond and nanosecond magics; link type must be Ethernet (1).
#include <cstdint>
#include <istream>  // complete type: PcapReader owns a unique_ptr<istream>
#include <ostream>
#include <memory>
#include <string>
#include <vector>

#include "common/types.h"

namespace hp {
namespace wire {

struct PcapPacket {
    TimeUs ts = 0;                  // microseconds since the epoch
    std::uint32_t orig_len = 0;     // length on the wire
    std::vector<std::uint8_t> data; // captured bytes
};

enum class PcapStatus : std::uint8_t {
    OK,
    END,         // clean end of file
    TRUNCATED,   // file ends inside a header or record
    BAD_RECORD,  // implausible record length
    BAD_HEADER   // bad magic, version or link type (see error())
};

class PcapReader {
public:
    bool open(const std::string& path);
    bool open_stream(std::unique_ptr<std::istream> in);  // tests use an istringstream
    PcapStatus next(PcapPacket& out);

    bool is_open() const { return in_ != nullptr; }
    bool nanosecond() const { return nano_; }
    bool big_endian() const { return big_; }
    std::uint32_t snaplen() const { return snaplen_; }
    const std::string& error() const { return error_; }

    static constexpr std::uint32_t kMaxRecordLen = 262144;  // hostile-length cap

private:
    std::size_t read_some(std::uint8_t* dst, std::size_t n);
    bool read_header();

    std::unique_ptr<std::istream> in_;
    bool big_ = false, nano_ = false;
    std::uint32_t snaplen_ = 0;
    std::string error_;
};

class PcapWriter {
public:
    // Writes the global header immediately. Defaults: little-endian, microseconds.
    explicit PcapWriter(std::ostream& out, bool nano = false, bool big_endian = false);
    void write(TimeUs ts, const std::uint8_t* data, std::size_t len);
    void write(TimeUs ts, const std::vector<std::uint8_t>& data) { write(ts, data.data(), data.size()); }

private:
    void put16(std::uint16_t v);
    void put32(std::uint32_t v);
    std::ostream& out_;
    bool nano_, big_;
};

}  // namespace wire
}  // namespace hp
