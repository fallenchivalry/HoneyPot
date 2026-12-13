#include "decoy/http_util.h"

#include <cctype>

namespace hp {
namespace gw {

namespace {

const std::size_t kMaxHeader = 16 * 1024;
const std::size_t kMaxBody = 16 * 1024;

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string trim(const std::string& s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
    return s.substr(b, e - b);
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

HttpParse parse_http_request(const std::string& buf, HttpRequest& req) {
    if (buf.empty()) return HttpParse::NEED_MORE;
    // Real requests start with a method in capital letters. Anything else (a TLS hello,
    // random scanner bytes) is not HTTP, so do not sit and wait for it.
    if (buf[0] < 'A' || buf[0] > 'Z') return HttpParse::BAD;

    // find the blank line that ends the headers
    const std::size_t crlf = buf.find("\r\n\r\n");
    const std::size_t lf = buf.find("\n\n");
    std::size_t end = std::string::npos;
    std::size_t skip = 0;
    if (crlf != std::string::npos && (lf == std::string::npos || crlf < lf)) {
        end = crlf;
        skip = 4;
    } else if (lf != std::string::npos) {
        end = lf;
        skip = 2;
    }
    if (end == std::string::npos) return buf.size() > kMaxHeader ? HttpParse::BAD : HttpParse::NEED_MORE;

    // request line: METHOD PATH [VERSION]
    std::size_t line_end = buf.find('\n');
    const std::string first = trim(buf.substr(0, line_end));
    const std::size_t sp1 = first.find(' ');
    if (sp1 == std::string::npos) return HttpParse::BAD;
    const std::size_t sp2 = first.find(' ', sp1 + 1);
    req.method = first.substr(0, sp1);
    req.path = sp2 == std::string::npos ? first.substr(sp1 + 1) : first.substr(sp1 + 1, sp2 - sp1 - 1);
    if (req.path.empty()) return HttpParse::BAD;

    // headers: we only care about User-Agent and Content-Length
    const std::string head = buf.substr(0, end);
    std::size_t content_length = 0;
    std::size_t pos = line_end + 1;
    while (pos < head.size()) {
        std::size_t nl = head.find('\n', pos);
        if (nl == std::string::npos) nl = head.size();
        const std::string line = trim(head.substr(pos, nl - pos));
        pos = nl + 1;
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        const std::string name = lower(trim(line.substr(0, colon)));
        const std::string value = trim(line.substr(colon + 1));
        if (name == "user-agent") {
            req.user_agent = value;
        } else if (name == "content-length") {
            for (char c : value) {
                if (c < '0' || c > '9') break;
                content_length = content_length * 10 + static_cast<std::size_t>(c - '0');
                if (content_length > kMaxBody) return HttpParse::BAD;
            }
        }
    }

    const std::size_t body_start = end + skip;
    if (buf.size() < body_start + content_length) return HttpParse::NEED_MORE;
    req.body = buf.substr(body_start, content_length);
    return HttpParse::DONE;
}

std::string http_response(int status, const std::string& reason, const std::string& body,
                          const std::string& server_name) {
    std::string r = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\n";
    r += "Server: " + server_name + "\r\n";
    r += "Content-Type: text/html; charset=utf-8\r\n";
    r += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    r += "Connection: close\r\n\r\n";
    r += body;
    return r;
}

std::string url_decode(const std::string& s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') {
            out += ' ';
        } else if (s[i] == '%' && i + 2 < s.size() && hex_value(s[i + 1]) >= 0 && hex_value(s[i + 2]) >= 0) {
            out += static_cast<char>(hex_value(s[i + 1]) * 16 + hex_value(s[i + 2]));
            i += 2;
        } else {
            out += s[i];
        }
    }
    return out;
}

std::string form_get(const std::string& body, const std::string& key) {
    std::size_t pos = 0;
    while (pos <= body.size()) {
        std::size_t amp = body.find('&', pos);
        if (amp == std::string::npos) amp = body.size();
        const std::string pair = body.substr(pos, amp - pos);
        const std::size_t eq = pair.find('=');
        if (eq != std::string::npos && lower(url_decode(pair.substr(0, eq))) == key) {
            return url_decode(pair.substr(eq + 1));
        }
        pos = amp + 1;
    }
    return std::string();
}

std::string printable(const std::string& s, std::size_t max_len) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    const std::size_t n = s.size() < max_len ? s.size() : max_len;
    for (std::size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c >= 0x20 && c < 0x7f) {
            out += static_cast<char>(c);
        } else {
            out += "\\x";
            out += hex[c >> 4];
            out += hex[c & 0xF];
        }
    }
    if (s.size() > max_len) out += "...";
    return out;
}

}  // namespace gw
}  // namespace hp
