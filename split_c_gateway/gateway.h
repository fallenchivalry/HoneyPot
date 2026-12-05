#pragma once
// Split C: Gateway. Namespace hp::gw. Gateway takes an IDetector& and an ILogSink&.
namespace hp {
namespace gw {

const char* version();

// TODO(C): net_compat/net_compat.h (Winsock/BSD wrapper), gateway/gateway.h
//          (poll loop, trap + service ports, routing by Action), nat/nat_table.h,
//          decoy/{http,ftp}_decoy.h, JsonlSink usage, dashboard/ (web + Python),
//          attack_sim/ (Python, loopback-only)

}  // namespace gw
}  // namespace hp
