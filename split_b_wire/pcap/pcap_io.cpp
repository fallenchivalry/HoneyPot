#include "pcap/pcap_io.h"

#include <fstream>
#include <istream>
#include <ostream>

#include "parser/byte_reader.h"

namespace hp {
namespace wire {

bool PcapReader::open(const std::string& path) {
    auto f = std::make_unique<std::ifstream>(path, std::ios::binary);
    if (!*f) {
        error_ = "cannot open " + path;
        return false;
    }
    return open_stream(std::move(f));
}

bool PcapReader::open_stream(std::unique_ptr<std::istream> in) {
    in_ = std::move(in);
    error_.clear();
    if (!read_header()) {
        in_.reset();
        return false;
    }
    return true;
}

std::size_t PcapReader::read_some(std::uint8_t* dst, std::size_t n) {
    in_->read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(n));
    return static_cast<std::size_t>(in_->gcount());
}

bool PcapReader::read_header() {
    std::uint8_t h[24];
    const std::size_t got = read_some(h, sizeof h);
    if (got >= 4 && h[0] == 0x0a && h[1] == 0x0d && h[2] == 0x0d && h[3] == 0x0a) {
        error_ = "pcapng is not supported; re-save the capture as classic pcap";
        return false;
    }
    if (got < sizeof h) {
        error_ = "file too short for a pcap header";
        return false;
    }
    constexpr std::uint32_t kMicro = 0xa1b2c3d4u, kNano = 0xa1b23c4du;
    ByteReader probe(h, 4);
    const std::uint32_t le = probe.le32();
    ByteReader probe2(h, 4);
    const std::uint32_t be = probe2.be32();
    if (le == kMicro) { big_ = false; nano_ = false; }
    else if (le == kNano) { big_ = false; nano_ = true; }
    else if (be == kMicro) { big_ = true; nano_ = false; }
    else if (be == kNano) { big_ = true; nano_ = true; }
    else {
        error_ = "bad pcap magic number";
        return false;
    }
    ByteReader r(h + 4, sizeof h - 4);
    const std::uint16_t major = big_ ? r.be16() : r.le16();
    big_ ? r.be16() : r.le16();  // minor
    r.skip(8);                   // thiszone, sigfigs
    snaplen_ = big_ ? r.be32() : r.le32();
    const std::uint32_t linktype = big_ ? r.be32() : r.le32();
    if (major != 2) {
        error_ = "unsupported pcap version";
        return false;
    }
    if (linktype != 1) {
        error_ = "unsupported link type " + std::to_string(linktype) + " (only Ethernet = 1)";
        return false;
    }
    return true;
}

PcapStatus PcapReader::next(PcapPacket& out) {
    if (!in_) return PcapStatus::END;
    std::uint8_t h[16];
    const std::size_t got = read_some(h, sizeof h);
    if (got == 0) return PcapStatus::END;
    if (got < sizeof h) {
        error_ = "file ends inside a record header";
        return PcapStatus::TRUNCATED;
    }
    ByteReader r(h, sizeof h);
    const std::uint32_t sec = big_ ? r.be32() : r.le32();
    const std::uint32_t sub = big_ ? r.be32() : r.le32();
    const std::uint32_t caplen = big_ ? r.be32() : r.le32();
    const std::uint32_t origlen = big_ ? r.be32() : r.le32();
    if (caplen > kMaxRecordLen) {
        error_ = "record length " + std::to_string(caplen) + " exceeds the sanity cap";
        return PcapStatus::BAD_RECORD;
    }
    out.data.resize(caplen);
    if (caplen > 0 && read_some(out.data.data(), caplen) < caplen) {
        error_ = "file ends inside a packet";
        return PcapStatus::TRUNCATED;
    }
    out.orig_len = origlen;
    out.ts = static_cast<TimeUs>(sec) * kUsPerSec + (nano_ ? sub / 1000u : sub);
    return PcapStatus::OK;
}

PcapWriter::PcapWriter(std::ostream& out, bool nano, bool big_endian) : out_(out), nano_(nano), big_(big_endian) {
    put32(nano ? 0xa1b23c4du : 0xa1b2c3d4u);
    put16(2);
    put16(4);
    put32(0);      // thiszone
    put32(0);      // sigfigs
    put32(65535);  // snaplen
    put32(1);      // Ethernet
}

void PcapWriter::put16(std::uint16_t v) {
    const char b[2] = {static_cast<char>(big_ ? v >> 8 : v & 0xFF), static_cast<char>(big_ ? v & 0xFF : v >> 8)};
    out_.write(b, 2);
}

void PcapWriter::put32(std::uint32_t v) {
    char b[4];
    for (int i = 0; i < 4; ++i) {
        const int shift = big_ ? 24 - 8 * i : 8 * i;
        b[i] = static_cast<char>((v >> shift) & 0xFF);
    }
    out_.write(b, 4);
}

void PcapWriter::write(TimeUs ts, const std::uint8_t* data, std::size_t len) {
    const std::uint32_t sub = static_cast<std::uint32_t>(ts % kUsPerSec) * (nano_ ? 1000u : 1u);
    put32(static_cast<std::uint32_t>(ts / kUsPerSec));
    put32(sub);
    put32(static_cast<std::uint32_t>(len));
    put32(static_cast<std::uint32_t>(len));
    out_.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
}

}  // namespace wire
}  // namespace hp
