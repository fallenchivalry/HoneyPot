#include "pcap/pcap_source.h"

namespace hp {
namespace wire {

bool PcapFileSource::open(const std::string& path, const SourceOptions& opt, std::unique_ptr<PcapFileSource>& out,
                          std::string& error) {
    PcapReader reader;
    if (!reader.open(path)) {
        error = reader.error();
        return false;
    }
    out = std::make_unique<PcapFileSource>(std::move(reader), opt);
    return true;
}

void PcapFileSource::drain(std::vector<Event>& scratch) {
    for (const Event& e : scratch) ready_.push_back(e);
    scratch.clear();
}

// After the packet's own event: a 530 reply to a PASS becomes an AUTH_ATTEMPT with the same ts.
void PcapFileSource::watch_ftp(const PcapPacket& pkt, const ParsedPacket& p) {
    if (p.proto != Proto::TCP || !p.l4_present || p.payload_len == 0) return;
    if (!ftp_.is_ftp_port(p.tcp.sport) && !ftp_.is_ftp_port(p.tcp.dport)) return;
    std::vector<Event> auth;
    ftp_.on_segment(pkt.ts, p.ip.src, p.tcp.sport, p.ip.dst, p.tcp.dport, pkt.data.data() + p.payload_off, p.payload_len, auth);
    stats_.auth_attempts += auth.size();
    drain(auth);
}

void PcapFileSource::process(const PcapPacket& pkt) {
    ParsedPacket p;
    CaptureInfo cap;
    cap.truncated = pkt.orig_len > pkt.data.size();
    const ParseStatus ps = parse_frame(pkt.data.data(), pkt.data.size(), p, cap);
    if (p.ip.tso_zero_len) ++stats_.tso_zero_len;
    if (p.snap_truncated) ++stats_.snap_truncated;
    if (ps == ParseStatus::NOT_IPV4) {
        ++stats_.skipped_non_ip;
        return;
    }
    if (!p.have_addrs) {  // cannot attribute it to a source, so there is nothing to emit
        ++stats_.skipped_unparseable;
        return;
    }

    Event e;
    e.ts = pkt.ts;
    e.kind = EventKind::PACKET;
    e.proto = p.proto;
    e.src = p.ip.src;
    e.dst = p.ip.dst;
    e.length = p.ip.total_len;

    bool malformed = ps == ParseStatus::MALFORMED;
    if (!malformed && opt_.verify_checksums && (!p.ip.checksum_ok || !p.l4_checksum_ok)) malformed = true;

    std::vector<Event> scratch;
    if (malformed) {
        // A broken packet is never fed to the tracker, but earlier timers must still fire first.
        if (opt_.use_tracker) {
            tracker_.advance(pkt.ts, scratch);
            drain(scratch);
        }
        e.hint = ScanHint::MALFORMED;
        ++stats_.malformed_events;
        ready_.push_back(e);
        return;
    }

    if (!opt_.use_tracker) {  // MVP behaviour: stateless hints only
        if (p.l4_present) {
            if (p.proto == Proto::TCP) {
                e.sport = p.tcp.sport;
                e.dport = p.tcp.dport;
                e.tcp_flags = p.tcp.flags;
                e.hint = classify_tcp_flags(p.tcp.flags);
            } else if (p.proto == Proto::UDP) {
                e.sport = p.udp.sport;
                e.dport = p.udp.dport;
            }
        }
        ready_.push_back(e);
        watch_ftp(pkt, p);
        return;
    }

    PacketInfo info;
    info.ts = pkt.ts;
    info.proto = p.proto;
    info.has_l4 = p.l4_present;
    info.src = p.ip.src;
    info.dst = p.ip.dst;
    info.length = p.ip.total_len;
    info.payload_len = p.payload_len;
    if (p.l4_present) {
        if (p.proto == Proto::TCP) {
            info.sport = p.tcp.sport;
            info.dport = p.tcp.dport;
            info.flags = p.tcp.flags;
        } else if (p.proto == Proto::UDP) {
            info.sport = p.udp.sport;
            info.dport = p.udp.dport;
        } else if (p.proto == Proto::ICMP && p.icmp.type == 3 && p.icmp_inner.valid) {
            info.icmp_unreach = true;
            info.icmp_code = p.icmp.code;
            info.inner_proto = p.icmp_inner.proto;
            info.inner_src = p.icmp_inner.src;
            info.inner_dst = p.icmp_inner.dst;
            info.inner_sport = p.icmp_inner.sport;
            info.inner_dport = p.icmp_inner.dport;
        }
    }
    tracker_.on_packet(info, scratch);
    drain(scratch);
    watch_ftp(pkt, p);
}

bool PcapFileSource::next(Event& out) {
    for (;;) {
        if (!ready_.empty()) {
            out = ready_.front();
            ready_.pop_front();
            if (out.ts < last_emit_ts_) {  // pcaps from several interfaces can step backwards
                out.ts = last_emit_ts_;
                ++stats_.ts_clamped;
            }
            last_emit_ts_ = out.ts;
            ++stats_.events;
            return true;
        }
        if (eof_) return false;

        PcapPacket pkt;
        const PcapStatus st = reader_.next(pkt);
        if (st != PcapStatus::OK) {
            if (st != PcapStatus::END) error_ = reader_.error();
            eof_ = true;
            if (opt_.use_tracker) {  // let pending timers expire so the last probes are reported
                std::vector<Event> scratch;
                tracker_.flush(scratch);
                drain(scratch);
            }
            continue;
        }
        ++stats_.packets_read;

        if (opt_.paced && opt_.pace && have_prev_ && pkt.ts > prev_ts_) opt_.pace(pkt.ts - prev_ts_);
        have_prev_ = true;
        prev_ts_ = pkt.ts;

        process(pkt);
    }
}

}  // namespace wire
}  // namespace hp
