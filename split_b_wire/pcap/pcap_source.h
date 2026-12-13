#pragma once
// PcapFileSource: replays a classic pcap as hp::Event objects (IEventSource).
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "common/config.h"
#include "common/interfaces.h"
#include "parser/ftp.h"
#include "parser/packet.h"
#include "pcap/pcap_io.h"
#include "tcp_track/classify.h"
#include "tcp_track/tracker.h"

namespace hp {
namespace wire {

}  // namespace wire
}  // namespace hp

#ifdef HP_OWN_DS
#include "tcp_track/core_ds.h"
#endif

namespace hp {
namespace wire {

// The tracker the source uses: Split A's HashTable and MinHeap with -DHP_OWN_DS=ON (the README's
// containers seam), std containers otherwise. The define is PUBLIC on hp_wire, so every
// translation unit agrees on this type.
#ifdef HP_OWN_DS
using DefaultTracker = CoreTracker;
#else
using DefaultTracker = FlowTracker<StdFlowTable>;
#endif

struct SourceOptions {
    bool verify_checksums = false;   // wire.verify_checksums: bad checksum -> MALFORMED
    bool paced = false;              // wire.pcap_paced: call pace() between packets
    // Paced replay needs real waiting, but wire code may not use std::chrono, so the
    // caller supplies the sleep. Called with the capture-time gap to the previous packet.
    std::function<void(TimeUs)> pace;
    // wire.tracker: stateful hints (once-per-flow SYN, resolved SYN mode, CONNECT, ACK,
    // UDP_PROBE). Off = the MVP behaviour: every initial SYN is SYN_ONLY, no other hints.
    bool use_tracker = true;
    TrackerOptions tracker;
    // wire.ftp_ports: FTP control ports whose failed logins become AUTH_ATTEMPT events. Empty = off.
    std::vector<std::uint16_t> ftp_ports = {21, 2121};

    static SourceOptions from_config(const Config& cfg) {
        SourceOptions o;
        o.verify_checksums = cfg.get_bool("wire.verify_checksums", false);
        o.paced = cfg.get_bool("wire.pcap_paced", false);
        o.use_tracker = cfg.get_bool("wire.tracker", true);
        o.tracker = TrackerOptions::from_config(cfg);
        if (!cfg.get("wire.ftp_ports").empty()) o.ftp_ports = cfg.get_ports("wire.ftp_ports");
        return o;
    }
};

struct SourceStats {
    std::uint64_t packets_read = 0;
    std::uint64_t events = 0;              // events handed to the caller (includes synthesized ones)
    std::uint64_t skipped_non_ip = 0;      // ARP, IPv6, ...
    std::uint64_t skipped_unparseable = 0; // too broken to know the source address
    std::uint64_t malformed_events = 0;
    std::uint64_t ts_clamped = 0;
    std::uint64_t tso_zero_len = 0;        // IPv4 total length 0 (offload), accepted
    std::uint64_t snap_truncated = 0;      // record cut by the snaplen, accepted
    std::uint64_t auth_attempts = 0;       // AUTH_ATTEMPT events from FTP 530 replies          // events raised to the previous timestamp (capture out of order)
};

class PcapFileSource : public IEventSource {
public:
    explicit PcapFileSource(PcapReader reader, SourceOptions opt = {})
        : reader_(std::move(reader)), opt_(std::move(opt)), tracker_(opt_.tracker), ftp_(opt_.ftp_ports) {}

    // Returns false when the source cannot be opened; error() says why.
    static bool open(const std::string& path, const SourceOptions& opt, std::unique_ptr<PcapFileSource>& out,
                     std::string& error);

    bool next(Event& out) override;

    const SourceStats& stats() const { return stats_; }
    const TrackerStats& tracker_stats() const { return tracker_.stats(); }
    // Non-empty if the file ended abnormally (truncated record, bad length).
    const std::string& error() const { return error_; }

private:
    void process(const PcapPacket& pkt);
    void drain(std::vector<Event>& scratch);
    void watch_ftp(const PcapPacket& pkt, const ParsedPacket& p);

    PcapReader reader_;
    SourceOptions opt_;
    DefaultTracker tracker_;
    FtpWatcher ftp_;
    SourceStats stats_;
    std::string error_;
    std::deque<Event> ready_;
    bool eof_ = false;
    bool have_prev_ = false;
    TimeUs prev_ts_ = 0;
    TimeUs last_emit_ts_ = 0;  // the engine requires non-decreasing ts within a stream
};

}  // namespace wire
}  // namespace hp
