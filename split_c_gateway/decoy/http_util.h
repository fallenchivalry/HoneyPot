#pragma once
// Just enough HTTP for a honeypot: read one request, build one response.
#include <cstddef>
#include <string>

namespace hp {
namespace gw {

struct HttpRequest {
    std::string method;
    std::string path;
    std::string user_agent;
    std::string body;
};

enum class HttpParse { NEED_MORE, DONE, BAD };

// `buf` is everything received so far. NEED_MORE means "wait for more bytes".
// Accepts both CRLF and bare LF line endings so it also works when typed into netcat.
HttpParse parse_http_request(const std::string& buf, HttpRequest& req);

std::string http_response(int status, const std::string& reason, const std::string& body,
                          const std::string& server_name);

std::string url_decode(const std::string& s);

// value of `key` in "a=1&b=2" (url-decoded), or "" if missing
std::string form_get(const std::string& body, const std::string& key);

// Make attacker-controlled text safe for the log: non-printable bytes become \xNN,
// and the result is cut to max_len input bytes.
std::string printable(const std::string& s, std::size_t max_len);

}  // namespace gw
}  // namespace hp
