#pragma once
// Bounds-checked reader over a byte buffer. Explicit endianness, never casts a
// struct onto bytes. A failed read sets a sticky flag and returns 0, so a parser
// can read a whole header and check ok() once at the end.
#include <cstddef>
#include <cstdint>

namespace hp {
namespace wire {

class ByteReader {
public:
    ByteReader() = default;
    ByteReader(const std::uint8_t* p, std::size_t n) : p_(p), n_(n) {}

    bool ok() const { return !failed_; }
    std::size_t remaining() const { return n_ - pos_; }
    std::size_t pos() const { return pos_; }
    const std::uint8_t* cursor() const { return p_ + pos_; }

    std::uint8_t u8() { return need(1) ? p_[pos_++] : std::uint8_t{0}; }

    std::uint16_t be16() {
        if (!need(2)) return 0;
        const std::uint16_t v = static_cast<std::uint16_t>((p_[pos_] << 8) | p_[pos_ + 1]);
        pos_ += 2;
        return v;
    }
    std::uint32_t be32() {
        if (!need(4)) return 0;
        const std::uint32_t v = (std::uint32_t(p_[pos_]) << 24) | (std::uint32_t(p_[pos_ + 1]) << 16) |
                                (std::uint32_t(p_[pos_ + 2]) << 8) | std::uint32_t(p_[pos_ + 3]);
        pos_ += 4;
        return v;
    }
    std::uint16_t le16() {
        if (!need(2)) return 0;
        const std::uint16_t v = static_cast<std::uint16_t>((p_[pos_ + 1] << 8) | p_[pos_]);
        pos_ += 2;
        return v;
    }
    std::uint32_t le32() {
        if (!need(4)) return 0;
        const std::uint32_t v = (std::uint32_t(p_[pos_ + 3]) << 24) | (std::uint32_t(p_[pos_ + 2]) << 16) |
                                (std::uint32_t(p_[pos_ + 1]) << 8) | std::uint32_t(p_[pos_]);
        pos_ += 4;
        return v;
    }

    bool skip(std::size_t k) {
        if (!need(k)) return false;
        pos_ += k;
        return true;
    }

    bool bytes(std::uint8_t* dst, std::size_t k) {
        if (!need(k)) return false;
        for (std::size_t i = 0; i < k; ++i) dst[i] = p_[pos_ + i];
        pos_ += k;
        return true;
    }

    // A bounded view of the next k bytes (e.g. the IP payload); advances this reader.
    // On failure returns a reader that is already in the failed state.
    ByteReader sub(std::size_t k) {
        ByteReader r;
        if (!need(k)) {
            r.failed_ = true;
            return r;
        }
        r.p_ = p_ + pos_;
        r.n_ = k;
        pos_ += k;
        return r;
    }

private:
    // Written as n_ - pos_ < k (pos_ <= n_ always) so a hostile k cannot overflow.
    bool need(std::size_t k) {
        if (failed_ || n_ - pos_ < k) {
            failed_ = true;
            return false;
        }
        return true;
    }

    const std::uint8_t* p_ = nullptr;
    std::size_t n_ = 0;
    std::size_t pos_ = 0;
    bool failed_ = false;
};

}  // namespace wire
}  // namespace hp
