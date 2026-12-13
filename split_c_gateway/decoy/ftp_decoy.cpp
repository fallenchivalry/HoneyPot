#include <cctype>

#include "decoy/decoys.h"
#include "decoy/http_util.h"

namespace hp {
namespace gw {

namespace {

const int kMaxFailedLogins = 10;       // after this many we hang up, like a real server would
const std::size_t kMaxLine = 1024;

// FTP look-alike: USER/PASS are always rejected, but we write down what was tried.
class FtpDecoy : public Responder {
public:
    std::string greeting() override { return "220 (vsFTPd 3.0.3)\r\n"; }

    bool on_data(const std::string& in, std::string& out) override {
        buf_ += in;
        for (;;) {
            const std::size_t nl = buf_.find('\n');
            if (nl == std::string::npos) break;
            std::string line = buf_.substr(0, nl);
            buf_.erase(0, nl + 1);
            if (!line.empty() && line[line.size() - 1] == '\r') line.erase(line.size() - 1);
            if (!handle(line, out)) return false;
        }
        return buf_.size() <= kMaxLine;  // a line that never ends is not FTP
    }

private:
    // returns false when the connection should close
    bool handle(const std::string& line, std::string& out) {
        std::string cmd = line;
        std::string arg;
        const std::size_t sp = line.find(' ');
        if (sp != std::string::npos) {
            cmd = line.substr(0, sp);
            arg = line.substr(sp + 1);
        }
        for (char& c : cmd) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));

        if (cmd == "USER") {
            user_ = arg;
            have_user_ = true;
            out += "331 Please specify the password.\r\n";
        } else if (cmd == "PASS") {
            if (!have_user_) {
                out += "503 Login with USER first.\r\n";
                return true;
            }
            Capture cap;
            cap.service = "ftp";
            cap.detail = "user=" + printable(user_, 64) + " pass=" + printable(arg, 64);
            cap.auth_attempt = true;
            captures.push_back(cap);
            have_user_ = false;
            ++failed_;
            out += "530 Login incorrect.\r\n";
            if (failed_ >= kMaxFailedLogins) {
                out += "421 Too many failed logins.\r\n";
                return false;
            }
        } else if (cmd == "QUIT") {
            out += "221 Goodbye.\r\n";
            return false;
        } else if (cmd == "SYST") {
            out += "215 UNIX Type: L8\r\n";
        } else if (cmd == "NOOP") {
            out += "200 NOOP ok.\r\n";
        } else if (cmd.empty()) {
            out += "500 Unknown command.\r\n";
        } else {
            out += "530 Please login with USER and PASS.\r\n";
        }
        return true;
    }

    std::string buf_;
    std::string user_;
    bool have_user_ = false;
    int failed_ = 0;
};

}  // namespace

std::unique_ptr<Responder> make_ftp_decoy() { return std::unique_ptr<Responder>(new FtpDecoy()); }

}  // namespace gw
}  // namespace hp
