#include <utility>

#include "decoy/decoys.h"
#include "decoy/http_util.h"

namespace hp {
namespace gw {

namespace {

// What a REDIRECT to a non-HTTP, non-FTP trap port connects to: a banner that looks like
// the service, then we log whatever the client sends first and hang up. mysql and postgres
// have no text banner, so those just wait for the client.
struct BannerInfo {
    std::uint16_t port;
    const char* service;
    const char* banner;
};

const BannerInfo kBanners[] = {
    {2222, "ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"},
    {2323, "telnet", "\r\nUbuntu 22.04.3 LTS\r\nlogin: "},
    {3306, "mysql", ""},
    {5432, "postgres", ""},
};

const BannerInfo* find_banner(std::uint16_t port) {
    for (const BannerInfo& b : kBanners) {
        if (b.port == port) return &b;
    }
    return nullptr;
}

class BannerDecoy : public Responder {
public:
    BannerDecoy(std::string service, std::string banner) : service_(std::move(service)), banner_(std::move(banner)) {}

    std::string greeting() override { return banner_; }

    bool on_data(const std::string& in, std::string&) override {
        Capture cap;
        cap.service = service_;
        cap.detail = "data=" + printable(in, 80);
        captures.push_back(cap);
        return false;
    }

private:
    std::string service_;
    std::string banner_;
};

}  // namespace

std::unique_ptr<Responder> make_banner_decoy(std::uint16_t port) {
    const BannerInfo* b = find_banner(port);
    if (b == nullptr) return std::unique_ptr<Responder>(new BannerDecoy("tcp", ""));
    return std::unique_ptr<Responder>(new BannerDecoy(b->service, b->banner));
}

DecoyKind decoy_kind_for_port(std::uint16_t port, std::uint16_t ftp_port) {
    if (port == 21 || port == ftp_port) return DecoyKind::FTP;
    if (find_banner(port) != nullptr) return DecoyKind::BANNER;
    return DecoyKind::HTTP;
}

std::unique_ptr<Responder> make_decoy(std::uint16_t port, std::uint16_t ftp_port) {
    switch (decoy_kind_for_port(port, ftp_port)) {
        case DecoyKind::FTP: return make_ftp_decoy();
        case DecoyKind::BANNER: return make_banner_decoy(port);
        case DecoyKind::HTTP: break;
    }
    return make_http_decoy();
}

}  // namespace gw
}  // namespace hp
