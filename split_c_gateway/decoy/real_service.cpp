#include "decoy/decoys.h"
#include "decoy/http_util.h"

namespace hp {
namespace gw {

namespace {

// The "protected asset". Nothing here is logged: only decoys record what they see.
class RealService : public Responder {
public:
    bool on_data(const std::string& in, std::string& out) override {
        buf_ += in;
        HttpRequest req;
        const HttpParse p = parse_http_request(buf_, req);
        if (p == HttpParse::NEED_MORE) return true;
        if (p == HttpParse::BAD) {
            out += http_response(400, "Bad Request", "<h1>400 Bad Request</h1>", "hp-real/1.0");
        } else if (req.path == "/" || req.path == "/index.html") {
            out += http_response(200, "OK",
                                 "<!doctype html><html><head><title>Internal Portal</title></head>"
                                 "<body><h1>Internal Portal</h1><p>Welcome. All systems normal.</p></body></html>",
                                 "hp-real/1.0");
        } else {
            out += http_response(404, "Not Found", "<h1>404 Not Found</h1>", "hp-real/1.0");
        }
        return false;
    }

private:
    std::string buf_;
};

}  // namespace

std::unique_ptr<Responder> make_real_service() { return std::unique_ptr<Responder>(new RealService()); }

}  // namespace gw
}  // namespace hp
