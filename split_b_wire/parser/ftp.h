#pragma once
// FTP control-channel watcher (RFC 959): turns failed logins seen on the wire into AUTH_ATTEMPT
// events, the replay-side equivalent of Split C's FTP decoy (Split A contract, open item 7).
//
// A failed login is a "530" reply from the server that answers a PASS command from the client.
// Requiring the PASS keeps "530 Please login with USER and PASS" (a reply to any command sent
// before logging in, e.g. by a scanner poking the port) from counting as a password guess.
// Replies are line-based: "530 text" is a final line, "530-text" starts a multi-line reply whose
// final line is "530 text" again, so only lines whose code is followed by a space are counted.
// Limitation: a line split across two TCP segments is not reassembled; real FTP servers send each
// short reply in one segment.
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "common/event.h"
#include "common/types.h"

namespace hp {
namespace wire {

namespace ftp {

// Calls f(line_start, line_len) for every line in a payload (CRLF or LF terminated; the last
// line may be unterminated).
template <class F>
void for_each_line(const std::uint8_t* p, std::size_t n, F f) {
    std::size_t start = 0;
    for (std::size_t i = 0; i <= n; ++i) {
        if (i == n || p[i] == '\n') {
            std::size_t end = i;
            if (end > start && p[end - 1] == '\r') --end;
            if (end > start) f(p + start, end - start);
            start = i + 1;
        }
    }
}

// 3-digit reply code of a final reply line ("530 ..."), or -1 for anything else.
inline int final_reply_code(const std::uint8_t* l, std::size_t n) {
    if (n < 4 || l[3] != ' ') return -1;
    for (int i = 0; i < 3; ++i)
        if (l[i] < '0' || l[i] > '9') return -1;
    return (l[0] - '0') * 100 + (l[1] - '0') * 10 + (l[2] - '0');
}

// True for a client line that is the PASS command (case-insensitive, "PASS" alone or "PASS x").
inline bool is_pass_command(const std::uint8_t* l, std::size_t n) {
    if (n < 4) return false;
    const char want[] = "PASS";
    for (int i = 0; i < 4; ++i)
        if ((l[i] & 0xDF) != want[i]) return false;  // ASCII upper-case fold
    return n == 4 || l[4] == ' ';
}

}  // namespace ftp

class FtpWatcher {
public:
    explicit FtpWatcher(std::vector<std::uint16_t> ports = {21, 2121}, std::size_t max_sessions = 10000)
        : ports_(std::move(ports)), max_sessions_(max_sessions) {}

    bool is_ftp_port(std::uint16_t port) const {
        for (std::uint16_t p : ports_)
            if (p == port) return true;
        return false;
    }

    // One TCP segment with payload. Appends an AUTH_ATTEMPT event for each failed login it ends.
    void on_segment(TimeUs ts, Ipv4 src, std::uint16_t sport, Ipv4 dst, std::uint16_t dport, const std::uint8_t* payload,
                    std::size_t len, std::vector<Event>& out) {
        if (len == 0) return;
        if (is_ftp_port(dport)) {  // client -> server: remember a PASS
            bool pass = false;
            ftp::for_each_line(payload, len, [&pass](const std::uint8_t* l, std::size_t n) { pass |= ftp::is_pass_command(l, n); });
            if (pass) {
                if (sessions_.size() >= max_sessions_ && !sessions_.count(key(src, sport))) sessions_.clear();  // hostile-size cap
                sessions_[key(src, sport)] = true;
            }
        } else if (is_ftp_port(sport)) {  // server -> client: a reply
            auto it = sessions_.find(key(dst, dport));
            if (it == sessions_.end()) return;
            ftp::for_each_line(payload, len, [&](const std::uint8_t* l, std::size_t n) {
                const int code = ftp::final_reply_code(l, n);
                if (code < 0 || !it->second) return;
                if (code == 530) {  // the password was rejected
                    Event e;
                    e.ts = ts;
                    e.kind = EventKind::AUTH_ATTEMPT;
                    e.proto = Proto::TCP;
                    e.src = dst;  // the client
                    e.dst = src;
                    e.sport = dport;
                    e.dport = sport;
                    e.aux = ++attempts_[dst.v];
                    out.push_back(e);
                    ++failures_;
                }
                if (code == 530 || code == 230 || code == 202 || code >= 400) it->second = false;  // PASS answered
            });
        }
    }

    std::uint64_t failures() const { return failures_; }

private:
    static std::uint64_t key(Ipv4 ip, std::uint16_t port) { return (std::uint64_t(ip.v) << 16) | port; }
    std::vector<std::uint16_t> ports_;
    std::size_t max_sessions_;
    std::unordered_map<std::uint64_t, bool> sessions_;      // client (ip, port) -> PASS awaiting a reply
    std::unordered_map<std::uint32_t, std::uint32_t> attempts_;  // client ip -> failed logins so far (aux)
    std::uint64_t failures_ = 0;
};

}  // namespace wire
}  // namespace hp
