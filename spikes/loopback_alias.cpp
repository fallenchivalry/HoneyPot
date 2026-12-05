// Spike 2: can a client bind to 127.0.0.N so the server sees distinct sources?
// The live demo depends on this (all attackers would otherwise be 127.0.0.1).
//
//   spike_loopback_alias                  tests 127.0.0.2 .. 127.0.0.4
//   spike_loopback_alias 127.0.0.7 ...    tests the aliases you give
//
// Exit code 0 = every alias PASSED. On FAIL, use a second laptop or a VM as the attacker.
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sock_t;
typedef int sl_t;
static const sock_t kBad = INVALID_SOCKET;
static void close_sock(sock_t s) { closesocket(s); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int sock_t;
typedef socklen_t sl_t;
static const sock_t kBad = -1;
static void close_sock(sock_t s) { close(s); }
#endif

static bool try_alias(const char* alias) {
    sock_t listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener == kBad) {
        std::printf("  socket() failed\n");
        return false;
    }
    sockaddr_in srv;
    std::memset(&srv, 0, sizeof srv);
    srv.sin_family = AF_INET;
    srv.sin_addr.s_addr = htonl(INADDR_ANY);
    srv.sin_port = 0;  // ephemeral
    if (bind(listener, reinterpret_cast<sockaddr*>(&srv), sizeof srv) != 0 || listen(listener, 4) != 0) {
        std::printf("  bind/listen on 0.0.0.0 failed\n");
        close_sock(listener);
        return false;
    }
    sl_t len = sizeof srv;
    getsockname(listener, reinterpret_cast<sockaddr*>(&srv), &len);
    const unsigned short port = ntohs(srv.sin_port);

    sock_t client = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in src;
    std::memset(&src, 0, sizeof src);
    src.sin_family = AF_INET;
    src.sin_port = 0;
    if (inet_pton(AF_INET, alias, &src.sin_addr) != 1 ||
        bind(client, reinterpret_cast<sockaddr*>(&src), sizeof src) != 0) {
        std::printf("  cannot bind the client to %s\n", alias);
        close_sock(client);
        close_sock(listener);
        return false;
    }

    sockaddr_in dst;
    std::memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
    if (connect(client, reinterpret_cast<sockaddr*>(&dst), sizeof dst) != 0) {
        std::printf("  connect from %s failed\n", alias);
        close_sock(client);
        close_sock(listener);
        return false;
    }

    sockaddr_in peer;
    sl_t plen = sizeof peer;
    sock_t accepted = accept(listener, reinterpret_cast<sockaddr*>(&peer), &plen);
    bool ok = false;
    if (accepted != kBad) {
        char seen[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &peer.sin_addr, seen, sizeof seen);
        std::printf("  server saw source %s (wanted %s)\n", seen, alias);
        ok = std::strcmp(seen, alias) == 0;
        close_sock(accepted);
    }
    close_sock(client);
    close_sock(listener);
    return ok;
}

int main(int argc, char** argv) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::printf("WSAStartup failed\n");
        return 2;
    }
#endif
    const char* defaults[] = {"127.0.0.2", "127.0.0.3", "127.0.0.4"};
    int failures = 0;
    const int n = argc > 1 ? argc - 1 : 3;
    for (int i = 0; i < n; ++i) {
        const char* alias = argc > 1 ? argv[i + 1] : defaults[i];
        std::printf("alias %s\n", alias);
        const bool ok = try_alias(alias);
        std::printf("  -> %s\n", ok ? "PASS" : "FAIL");
        if (!ok) ++failures;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    std::printf("%s\n", failures == 0 ? "ALL PASS: distinct loopback sources work here"
                                      : "SOME FAILED: use a second laptop or a VM as the attacker");
    return failures == 0 ? 0 : 1;
}
