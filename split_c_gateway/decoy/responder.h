#pragma once
// A Responder is the "server side" of one connection: the HTTP login page, the FTP
// server, the real-service stub. It never touches a socket. The gateway hands it the bytes
// the client sent and sends back whatever the responder puts in `out`. That keeps every
// protocol testable with plain strings.
#include <string>
#include <vector>

namespace hp {
namespace gw {

// Something worth logging that a decoy saw.
struct Capture {
    std::string service;        // "http", "ftp", "ssh", ...
    std::string detail;         // e.g. "GET /admin ua=curl/8.5" or "user=root pass=1234"
    bool auth_attempt = false;  // true for a failed login: the gateway also tells the detector
};

class Responder {
public:
    virtual ~Responder() {}

    // Bytes to send as soon as the client connects (a banner), or "".
    virtual std::string greeting() { return std::string(); }

    // `in` = bytes that just arrived. Append the reply to `out`.
    // Return false when the connection should be closed once `out` is flushed.
    virtual bool on_data(const std::string& in, std::string& out) = 0;

    // Filled by on_data; the gateway empties it after every call.
    std::vector<Capture> captures;
};

}  // namespace gw
}  // namespace hp
