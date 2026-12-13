#pragma once
// net_compat: the ONLY place in the project that touches Winsock / BSD sockets.
// Everything above it (gateway, decoys, tests) calls these plain functions and never
// includes an OS header, so the same code builds on Linux and Windows.
#include <cstddef>
#include <cstdint>
#include <string>

namespace hp {
namespace gw {
namespace net {

// A file descriptor on Linux, a SOCKET handle on Windows.
using Socket = std::intptr_t;
constexpr Socket kInvalid = -1;

// Return values of recv_some / send_some. A positive number is a byte count.
constexpr long kWouldBlock = -1;  // nothing to read / buffer full, try again later
constexpr long kError = -2;       // the connection is broken

// Bits for PollItem::events and PollItem::revents.
constexpr short kIn = 1;   // readable (on a listener: a new connection is waiting)
constexpr short kOut = 4;  // writable
constexpr short kErr = 8;  // error or hang-up (only ever shows up in revents)

struct PollItem {
    Socket fd = kInvalid;
    short events = 0;
    short revents = 0;
};

// Call once before any other function (WSAStartup on Windows, nothing on Linux).
bool startup(std::string& err);
void cleanup();

// "127.0.0.2" -> 0x7F000002 (host byte order, same as hp::Ipv4).
bool parse_ipv4(const std::string& text, std::uint32_t& host_order);

// Non-blocking listening socket. port 0 = let the OS pick one (see local_port).
Socket listen_tcp(const std::string& ip, std::uint16_t port, std::string& err);
std::uint16_t local_port(Socket s);

// Take one finished connection off a listener. Returns kInvalid when none is waiting.
// peer_ip is in host byte order. The new socket is already non-blocking.
Socket accept_conn(Socket listener, std::uint32_t& peer_ip, std::uint16_t& peer_port);

// Blocking connect (only ever used towards loopback, where it returns at once), then the
// socket is switched to non-blocking. from_ip optionally picks the source address, e.g.
// "127.0.0.2", which is how tests and tools pretend to be different machines.
Socket connect_tcp(const std::string& ip, std::uint16_t port, std::string& err,
                   const std::string& from_ip = "");

bool set_nonblocking(Socket s);

// >0 bytes moved, 0 = the peer closed (recv only), kWouldBlock, or kError.
long recv_some(Socket s, char* buf, std::size_t n);
long send_some(Socket s, const char* data, std::size_t n);

void shutdown_write(Socket s);  // send a FIN but keep reading
void close_socket(Socket s);    // normal close (FIN)
void close_reset(Socket s);     // abortive close: the peer gets a RST

// Wait until something happens on one of the items or timeout_ms passes.
// Returns how many items have events, 0 on timeout, -1 on a real error.
int poll_sockets(PollItem* items, std::size_t n, int timeout_ms);

// Wall clock in microseconds since 1970 (this is what SystemClock uses).
std::uint64_t wall_clock_us();

}  // namespace net
}  // namespace gw
}  // namespace hp
