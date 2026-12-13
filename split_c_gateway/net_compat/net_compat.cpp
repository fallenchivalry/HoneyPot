#include "net_compat/net_compat.h"

#include <cstring>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#endif

namespace hp {
namespace gw {
namespace net {

// ---- small helpers that hide the Windows / Linux differences ----------------------------

#ifdef _WIN32
static SOCKET raw(Socket s) { return static_cast<SOCKET>(s); }
static Socket wrap(SOCKET s) { return s == INVALID_SOCKET ? kInvalid : static_cast<Socket>(s); }
static int last_err() { return WSAGetLastError(); }
static bool is_retry(int e) { return e == WSAEWOULDBLOCK || e == WSAEINTR; }
static std::string err_text(int e) { return "winsock error " + std::to_string(e); }
#else
static int raw(Socket s) { return static_cast<int>(s); }
static Socket wrap(int s) { return s < 0 ? kInvalid : static_cast<Socket>(s); }
static int last_err() { return errno; }
static bool is_retry(int e) { return e == EAGAIN || e == EWOULDBLOCK || e == EINTR; }
static std::string err_text(int e) { return std::string(std::strerror(e)) + " (" + std::to_string(e) + ")"; }
#endif

static bool make_addr(const std::string& ip, std::uint16_t port, sockaddr_in& addr) {
    std::memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    return inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) == 1;
}

// ---- setup -------------------------------------------------------------------------------

bool startup(std::string& err) {
#ifdef _WIN32
    WSADATA data;
    const int r = WSAStartup(MAKEWORD(2, 2), &data);
    if (r != 0) {
        err = "WSAStartup failed: " + std::to_string(r);
        return false;
    }
#else
    (void)err;
#endif
    return true;
}

void cleanup() {
#ifdef _WIN32
    WSACleanup();
#endif
}

bool parse_ipv4(const std::string& text, std::uint32_t& host_order) {
    in_addr a;
    if (inet_pton(AF_INET, text.c_str(), &a) != 1) return false;
    host_order = ntohl(a.s_addr);
    return true;
}

bool set_nonblocking(Socket s) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(raw(s), FIONBIO, &mode) == 0;
#else
#ifdef SO_NOSIGPIPE  // macOS has no MSG_NOSIGNAL, this is its equivalent
    int one = 1;
    setsockopt(raw(s), SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    const int flags = fcntl(raw(s), F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(raw(s), F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

// ---- listening and connecting -------------------------------------------------------------

Socket listen_tcp(const std::string& ip, std::uint16_t port, std::string& err) {
    sockaddr_in addr;
    if (!make_addr(ip, port, addr)) {
        err = "not an IPv4 address: " + ip;
        return kInvalid;
    }
    const Socket s = wrap(::socket(AF_INET, SOCK_STREAM, 0));
    if (s == kInvalid) {
        err = "socket() failed: " + err_text(last_err());
        return kInvalid;
    }
#ifndef _WIN32
    // lets us restart right away instead of waiting for old connections to time out
    int yes = 1;
    setsockopt(raw(s), SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
#endif
    if (::bind(raw(s), reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        err = "bind failed: " + err_text(last_err());
        close_socket(s);
        return kInvalid;
    }
    if (::listen(raw(s), 128) != 0) {
        err = "listen failed: " + err_text(last_err());
        close_socket(s);
        return kInvalid;
    }
    set_nonblocking(s);
    return s;
}

std::uint16_t local_port(Socket s) {
    sockaddr_in addr;
    std::memset(&addr, 0, sizeof addr);
    socklen_t len = sizeof addr;
    if (::getsockname(raw(s), reinterpret_cast<sockaddr*>(&addr), &len) != 0) return 0;
    return ntohs(addr.sin_port);
}

Socket accept_conn(Socket listener, std::uint32_t& peer_ip, std::uint16_t& peer_port) {
    sockaddr_in peer;
    std::memset(&peer, 0, sizeof peer);
    socklen_t len = sizeof peer;
    const Socket c = wrap(::accept(raw(listener), reinterpret_cast<sockaddr*>(&peer), &len));
    if (c == kInvalid) return kInvalid;
    peer_ip = ntohl(peer.sin_addr.s_addr);
    peer_port = ntohs(peer.sin_port);
    set_nonblocking(c);
    return c;
}

Socket connect_tcp(const std::string& ip, std::uint16_t port, std::string& err, const std::string& from_ip) {
    sockaddr_in dst;
    if (!make_addr(ip, port, dst)) {
        err = "not an IPv4 address: " + ip;
        return kInvalid;
    }
    const Socket s = wrap(::socket(AF_INET, SOCK_STREAM, 0));
    if (s == kInvalid) {
        err = "socket() failed: " + err_text(last_err());
        return kInvalid;
    }
    if (!from_ip.empty()) {
        sockaddr_in src;
        if (!make_addr(from_ip, 0, src) || ::bind(raw(s), reinterpret_cast<sockaddr*>(&src), sizeof src) != 0) {
            err = "cannot use " + from_ip + " as the source address";
            close_socket(s);
            return kInvalid;
        }
    }
    if (::connect(raw(s), reinterpret_cast<sockaddr*>(&dst), sizeof dst) != 0) {
        err = "connect to " + ip + ":" + std::to_string(port) + " failed: " + err_text(last_err());
        close_socket(s);
        return kInvalid;
    }
    set_nonblocking(s);
    return s;
}

// ---- moving bytes -------------------------------------------------------------------------

long recv_some(Socket s, char* buf, std::size_t n) {
#ifdef _WIN32
    const int r = ::recv(raw(s), buf, static_cast<int>(n), 0);
#else
    const ssize_t r = ::recv(raw(s), buf, n, 0);
#endif
    if (r >= 0) return static_cast<long>(r);
    return is_retry(last_err()) ? kWouldBlock : kError;
}

long send_some(Socket s, const char* data, std::size_t n) {
#ifdef _WIN32
    const int r = ::send(raw(s), data, static_cast<int>(n), 0);
#else
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL;  // a closed peer gives an error, not a SIGPIPE that kills us
#else
    const int flags = 0;
#endif
    const ssize_t r = ::send(raw(s), data, n, flags);
#endif
    if (r >= 0) return static_cast<long>(r);
    return is_retry(last_err()) ? kWouldBlock : kError;
}

void shutdown_write(Socket s) {
#ifdef _WIN32
    ::shutdown(raw(s), SD_SEND);
#else
    ::shutdown(raw(s), SHUT_WR);
#endif
}

void close_socket(Socket s) {
#ifdef _WIN32
    ::closesocket(raw(s));
#else
    ::close(raw(s));
#endif
}

void close_reset(Socket s) {
    // linger on with a timeout of 0 makes close() send a RST instead of a FIN
    linger lg;
    lg.l_onoff = 1;
    lg.l_linger = 0;
    setsockopt(raw(s), SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&lg), sizeof lg);
    close_socket(s);
}

// ---- waiting ------------------------------------------------------------------------------

int poll_sockets(PollItem* items, std::size_t n, int timeout_ms) {
#ifdef _WIN32
    std::vector<WSAPOLLFD> fds(n);
#else
    std::vector<pollfd> fds(n);
#endif
    for (std::size_t i = 0; i < n; ++i) {
        fds[i].fd = raw(items[i].fd);
        fds[i].events = 0;
        if (items[i].events & kIn) fds[i].events |= POLLIN;
        if (items[i].events & kOut) fds[i].events |= POLLOUT;
        fds[i].revents = 0;
    }
#ifdef _WIN32
    const int r = WSAPoll(fds.data(), static_cast<ULONG>(n), timeout_ms);
#else
    const int r = ::poll(fds.data(), static_cast<nfds_t>(n), timeout_ms);
#endif
    if (r < 0) return is_retry(last_err()) ? 0 : -1;
    for (std::size_t i = 0; i < n; ++i) {
        const short re = fds[i].revents;
        items[i].revents = 0;
        if (re & POLLIN) items[i].revents |= kIn;
        if (re & POLLOUT) items[i].revents |= kOut;
        if (re & (POLLERR | POLLHUP | POLLNVAL)) items[i].revents |= kErr;
    }
    return r;
}

// ---- time ---------------------------------------------------------------------------------

std::uint64_t wall_clock_us() {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER v;
    v.LowPart = ft.dwLowDateTime;
    v.HighPart = ft.dwHighDateTime;
    // Windows counts 100 ns ticks since 1601; 116444736000000000 of them come before 1970
    return (v.QuadPart - 116444736000000000ULL) / 10ULL;
#else
    timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<std::uint64_t>(ts.tv_sec) * 1000000ULL + static_cast<std::uint64_t>(ts.tv_nsec) / 1000ULL;
#endif
}

}  // namespace net
}  // namespace gw
}  // namespace hp
