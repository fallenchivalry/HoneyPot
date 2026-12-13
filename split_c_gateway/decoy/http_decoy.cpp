#include "decoy/decoys.h"
#include "decoy/http_util.h"

namespace hp {
namespace gw {

namespace {

const char* kServerName = "Apache/2.4.41 (Ubuntu)";

const char* kLoginPage =
    "<!doctype html><html><head><title>Admin Console - Sign in</title></head>"
    "<body style=\"font-family:sans-serif;max-width:320px;margin:80px auto\">"
    "<h2>Admin Console</h2>"
    "<form method=\"post\" action=\"/login\">"
    "<p><input name=\"username\" placeholder=\"Username\"></p>"
    "<p><input name=\"password\" type=\"password\" placeholder=\"Password\"></p>"
    "<p><button type=\"submit\">Sign in</button></p>"
    "</form></body></html>";

const char* kFailedPage =
    "<!doctype html><html><head><title>Admin Console - Sign in</title></head>"
    "<body style=\"font-family:sans-serif;max-width:320px;margin:80px auto\">"
    "<h2>Admin Console</h2><p style=\"color:#b00\">Invalid username or password.</p>"
    "<form method=\"post\" action=\"/login\">"
    "<p><input name=\"username\" placeholder=\"Username\"></p>"
    "<p><input name=\"password\" type=\"password\" placeholder=\"Password\"></p>"
    "<p><button type=\"submit\">Sign in</button></p>"
    "</form></body></html>";

// Fake login page. Logs the path and user agent of every request, and the username and
// password of every login attempt (which always fails).
class HttpDecoy : public Responder {
public:
    bool on_data(const std::string& in, std::string& out) override {
        buf_ += in;
        HttpRequest req;
        const HttpParse p = parse_http_request(buf_, req);
        if (p == HttpParse::NEED_MORE) return true;
        if (p == HttpParse::BAD) {
            out += http_response(400, "Bad Request", "<h1>400 Bad Request</h1>", kServerName);
            return false;
        }

        const std::string ua = printable(req.user_agent, 100);
        Capture cap;
        cap.service = "http";
        if (req.method == "POST") {
            std::string user = form_get(req.body, "username");
            if (user.empty()) user = form_get(req.body, "user");
            std::string pass = form_get(req.body, "password");
            if (pass.empty()) pass = form_get(req.body, "pass");
            if (!user.empty() || !pass.empty()) {
                cap.auth_attempt = true;
                cap.detail = "POST " + printable(req.path, 100) + " user=" + printable(user, 64) +
                             " pass=" + printable(pass, 64) + " ua=" + ua;
            } else {
                cap.detail = "POST " + printable(req.path, 100) + " body=" + printable(req.body, 80) + " ua=" + ua;
            }
            out += http_response(200, "OK", kFailedPage, kServerName);
        } else {
            cap.detail = printable(req.method, 16) + " " + printable(req.path, 100) + " ua=" + ua;
            out += http_response(200, "OK", kLoginPage, kServerName);
        }
        captures.push_back(cap);
        return false;  // one request per connection ("Connection: close")
    }

private:
    std::string buf_;
};

}  // namespace

std::unique_ptr<Responder> make_http_decoy() { return std::unique_ptr<Responder>(new HttpDecoy()); }

}  // namespace gw
}  // namespace hp
