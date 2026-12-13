#include "parser/packet.h"

namespace hp {
namespace wire {

bool parse_ethernet(ByteReader& r, EthHeader& out) {
    r.bytes(out.dst, 6);
    r.bytes(out.src, 6);
    std::uint16_t type = r.be16();
    out.vlan = false;
    if (type == kEtherVlan) {
        const std::uint16_t tci = r.be16();
        type = r.be16();
        out.vlan = true;
        out.vlan_id = static_cast<std::uint16_t>(tci & 0x0FFF);
    }
    out.ethertype = type;
    return r.ok();
}

bool parse_ipv4(ByteReader& r, Ipv4Header& out) {
    const std::uint8_t* start = r.cursor();
    const std::size_t avail = r.remaining();

    const std::uint8_t vihl = r.u8();
    r.u8();  // DSCP/ECN
    out.total_len = r.be16();
    out.ident = r.be16();
    const std::uint16_t ff = r.be16();
    out.ttl = r.u8();
    out.protocol = r.u8();
    out.checksum = r.be16();
    out.src.v = r.be32();
    out.dst.v = r.be32();
    if (!r.ok()) {
        out.why = "ip header truncated";
        return false;
    }
    out.addrs_valid = true;
    out.dont_fragment = (ff & 0x4000) != 0;
    out.more_fragments = (ff & 0x2000) != 0;
    out.frag_offset = static_cast<std::uint16_t>(ff & 0x1FFF);

    if ((vihl >> 4) != 4) {
        out.why = "ip version not 4";
        return false;
    }
    const unsigned ihl = vihl & 0x0Fu;
    if (ihl < 5) {
        out.why = "ip header length < 20";
        return false;
    }
    const std::size_t hl = static_cast<std::size_t>(ihl) * 4;
    if (hl > avail) {
        out.why = "ip options beyond capture";
        return false;
    }
    if (out.total_len == 0) {  // TSO: the real length is unknown until the NIC sends it
        out.tso_zero_len = true;
        out.total_len = static_cast<std::uint16_t>(avail > 0xFFFF ? 0xFFFF : avail);
    }
    if (out.total_len < hl) {
        out.why = "ip total length < header length";
        return false;
    }
    out.header_len = static_cast<std::uint8_t>(hl);
    if (!r.skip(hl - 20)) {
        out.why = "ip options truncated";
        return false;
    }
    out.checksum_ok = internet_checksum(start, hl) == 0;
    return true;
}

bool parse_tcp(ByteReader& r, TcpHeader& out) {
    const std::size_t avail = r.remaining();
    out.sport = r.be16();
    out.dport = r.be16();
    out.seq = r.be32();
    out.ack = r.be32();
    const std::uint8_t off = r.u8();
    out.flags = r.u8();
    out.window = r.be16();
    out.checksum = r.be16();
    out.urgent = r.be16();
    if (!r.ok()) return false;
    const unsigned words = off >> 4;
    if (words < 5) return false;
    const std::size_t hl = static_cast<std::size_t>(words) * 4;
    if (hl > avail) return false;
    out.header_len = static_cast<std::uint8_t>(hl);
    return r.skip(hl - 20);  // options are skipped, not interpreted
}

bool parse_udp(ByteReader& r, UdpHeader& out) {
    const std::size_t avail = r.remaining();
    out.sport = r.be16();
    out.dport = r.be16();
    out.length = r.be16();
    out.checksum = r.be16();
    if (!r.ok()) return false;
    return out.length >= 8 && out.length <= avail;
}

bool parse_icmp(ByteReader& r, IcmpHeader& out) {
    out.type = r.u8();
    out.code = r.u8();
    out.checksum = r.be16();
    out.rest = r.be32();
    return r.ok();
}

void parse_icmp_inner(ByteReader r, IcmpInner& out) {
    out = IcmpInner{};
    const std::size_t avail = r.remaining();
    const std::uint8_t vihl = r.u8();
    r.skip(8);  // TOS, total length, id, flags/fragment, TTL: not needed
    const std::uint8_t proto = r.u8();
    r.skip(2);  // checksum
    const std::uint32_t src = r.be32();
    const std::uint32_t dst = r.be32();
    if (!r.ok() || (vihl >> 4) != 4) return;
    const std::size_t hl = static_cast<std::size_t>(vihl & 0x0Fu) * 4;
    if (hl < 20 || hl > avail) return;
    if (!r.skip(hl - 20)) return;
    out.src.v = src;
    out.dst.v = dst;
    out.proto = proto == 6 ? Proto::TCP : proto == 17 ? Proto::UDP : proto == 1 ? Proto::ICMP : Proto::OTHER;
    if (out.proto == Proto::TCP || out.proto == Proto::UDP) {
        out.sport = r.be16();
        out.dport = r.be16();
        if (!r.ok()) return;  // quote too short to carry ports
    }
    out.valid = true;
}

std::uint16_t internet_checksum(const std::uint8_t* data, std::size_t len) {
    std::uint32_t sum = 0;
    std::size_t i = 0;
    for (; i + 1 < len; i += 2) sum += (std::uint32_t(data[i]) << 8) | data[i + 1];
    if (i < len) sum += std::uint32_t(data[i]) << 8;  // odd trailing byte, padded with zero
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum & 0xFFFFu);
}

std::uint16_t l4_checksum(Ipv4 src, Ipv4 dst, std::uint8_t protocol, const std::uint8_t* seg, std::size_t len) {
    std::uint32_t sum = 0;
    sum += (src.v >> 16) + (src.v & 0xFFFFu);
    sum += (dst.v >> 16) + (dst.v & 0xFFFFu);
    sum += protocol;
    sum += static_cast<std::uint32_t>(len);
    std::size_t i = 0;
    for (; i + 1 < len; i += 2) sum += (std::uint32_t(seg[i]) << 8) | seg[i + 1];
    if (i < len) sum += std::uint32_t(seg[i]) << 8;
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum & 0xFFFFu);
}

ParseStatus parse_frame(const std::uint8_t* data, std::size_t len, ParsedPacket& out, CaptureInfo cap) {
    out = ParsedPacket{};
    ByteReader r(data, len);
    auto bad = [&out](const char* why) {
        out.why = why;
        return out.status = ParseStatus::MALFORMED;
    };

    EthHeader eth;
    if (!parse_ethernet(r, eth)) return bad("ethernet header truncated");
    if (eth.ethertype != kEtherIpv4) return out.status = ParseStatus::NOT_IPV4;

    if (!parse_ipv4(r, out.ip)) {
        out.have_addrs = out.ip.addrs_valid;
        return bad(out.ip.why ? out.ip.why : "ip header invalid");
    }
    out.have_addrs = true;
    out.proto = out.ip.protocol == 6    ? Proto::TCP
                : out.ip.protocol == 17 ? Proto::UDP
                : out.ip.protocol == 1  ? Proto::ICMP
                                        : Proto::OTHER;

    // total_len bounds the payload: Ethernet padding after it is ignored. A total_len larger than
    // what was captured is a lie, unless the snaplen cut the record (then keep what we have).
    std::size_t seg_len = out.ip.total_len - out.ip.header_len;
    if (seg_len > r.remaining()) {
        if (!cap.truncated) return bad("ip total length exceeds captured bytes");
        out.snap_truncated = true;
        seg_len = r.remaining();
    }
    ByteReader seg = r.sub(seg_len);
    const std::uint8_t* seg_start = seg.cursor();

    if (out.ip.frag_offset != 0) {  // later fragment: no L4 header here
        out.payload_len = static_cast<std::uint16_t>(seg_len);
        return out.status = ParseStatus::OK;
    }
    // Checksums are only checkable on a whole datagram that was captured in full.
    const bool whole = !out.ip.more_fragments && !out.snap_truncated && !out.ip.tso_zero_len;

    // A snaplen cut inside the L4 header is a capture limit, not a broken packet: keep the
    // addresses and report no ports, as Wireshark does ("packet size limited during capture").
    auto cut_l4 = [&out]() {
        out.l4_present = false;
        out.payload_len = 0;
        return out.status = ParseStatus::OK;
    };
    bool ok = true;
    switch (out.proto) {
        case Proto::TCP:
            ok = parse_tcp(seg, out.tcp);
            if (!ok && out.snap_truncated) return cut_l4();
            if (!ok) return bad("tcp header invalid");
            if (whole) out.l4_checksum_ok = l4_checksum(out.ip.src, out.ip.dst, 6, seg_start, seg_len) == 0;
            break;
        case Proto::UDP: {
            ByteReader probe = seg;  // UDP length may legitimately exceed a fragment or a cut record
            ok = parse_udp(probe, out.udp);
            if (!ok && (out.ip.more_fragments || out.snap_truncated) && out.udp.length >= 8 && seg_len >= 8) {
                ok = true;
            }
            if (!ok && out.snap_truncated) return cut_l4();
            if (!ok) return bad(seg_len < 8 ? "udp header truncated" : "udp length invalid");
            seg.skip(8);
            if (whole && out.udp.checksum != 0)
                out.l4_checksum_ok = l4_checksum(out.ip.src, out.ip.dst, 17, seg_start, seg_len) == 0;
            break;
        }
        case Proto::ICMP:
            ok = parse_icmp(seg, out.icmp);
            if (!ok && out.snap_truncated) return cut_l4();
            if (!ok) return bad("icmp header truncated");
            if (whole) out.l4_checksum_ok = internet_checksum(seg_start, seg_len) == 0;
            if (out.icmp.type == 3) parse_icmp_inner(seg, out.icmp_inner);
            break;
        default:
            break;
    }
    out.l4_present = out.proto != Proto::OTHER;
    out.payload_len = static_cast<std::uint16_t>(seg.remaining());
    out.payload_off = static_cast<std::uint16_t>(seg.cursor() - data);
    return out.status = ParseStatus::OK;
}

}  // namespace wire
}  // namespace hp
