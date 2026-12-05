// Spike 3: is a capture saved from Wireshark a classic pcap (supported) or pcapng (not)?
//   spike_pcap_header capture.pcap
// Exit code: 0 = classic pcap, 2 = pcapng (re-save as "Wireshark/tcpdump - pcap"), 1 = other/error.
#include <cstdint>
#include <cstdio>
#include <cstring>

static std::uint32_t rd32(const unsigned char* p, bool big) {
    return big ? (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | p[3]
               : (std::uint32_t(p[3]) << 24) | (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[1]) << 8) | p[0];
}
static std::uint32_t rd16(const unsigned char* p, bool big) {
    return big ? (std::uint32_t(p[0]) << 8) | p[1] : (std::uint32_t(p[1]) << 8) | p[0];
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::printf("usage: spike_pcap_header <file>\n");
        return 1;
    }
    std::FILE* f = std::fopen(argv[1], "rb");
    if (!f) {
        std::printf("cannot open %s\n", argv[1]);
        return 1;
    }
    unsigned char h[24];
    const std::size_t got = std::fread(h, 1, sizeof h, f);
    std::fclose(f);
    if (got < 4) {
        std::printf("file too short\n");
        return 1;
    }
    static const unsigned char ng[4] = {0x0a, 0x0d, 0x0d, 0x0a};
    if (std::memcmp(h, ng, 4) == 0) {
        std::printf("pcapng detected: NOT supported. Re-save as classic pcap.\n");
        return 2;
    }
    if (got < sizeof h) {
        std::printf("too short for a pcap global header\n");
        return 1;
    }
    bool big = false, nano = false;
    if (std::memcmp(h, "\xa1\xb2\xc3\xd4", 4) == 0) { big = true; }
    else if (std::memcmp(h, "\xd4\xc3\xb2\xa1", 4) == 0) { big = false; }
    else if (std::memcmp(h, "\xa1\xb2\x3c\x4d", 4) == 0) { big = true; nano = true; }
    else if (std::memcmp(h, "\x4d\x3c\xb2\xa1", 4) == 0) { big = false; nano = true; }
    else {
        std::printf("unknown magic %02x%02x%02x%02x: not a pcap file\n", h[0], h[1], h[2], h[3]);
        return 1;
    }
    std::printf("classic pcap, %s-endian, %s timestamps\n", big ? "big" : "little", nano ? "nanosecond" : "microsecond");
    std::printf("version %u.%u, snaplen %u, linktype %u (1 = Ethernet)\n", rd16(h + 4, big), rd16(h + 6, big),
                rd32(h + 16, big), rd32(h + 20, big));
    return 0;
}
