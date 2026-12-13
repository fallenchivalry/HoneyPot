#pragma once
// Factories for everything that answers a connection inside the gateway.
#include <cstdint>
#include <memory>

#include "decoy/responder.h"

namespace hp {
namespace gw {

enum class DecoyKind { HTTP, FTP, BANNER };

// Which decoy a connection to `port` gets. FTP for port 21 and the configured FTP decoy
// port, a banner decoy for the ssh/telnet/mysql/postgres look-alike ports, HTTP for
// everything else (that is also what the real service port and the lure range get).
DecoyKind decoy_kind_for_port(std::uint16_t port, std::uint16_t ftp_port);

std::unique_ptr<Responder> make_decoy(std::uint16_t port, std::uint16_t ftp_port);

// the individual decoys (the tests build these directly)
std::unique_ptr<Responder> make_http_decoy();
std::unique_ptr<Responder> make_ftp_decoy();
std::unique_ptr<Responder> make_banner_decoy(std::uint16_t port);

// The stand-in for the protected asset: a tiny HTTP page.
std::unique_ptr<Responder> make_real_service();

}  // namespace gw
}  // namespace hp
