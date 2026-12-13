// hp_tracegen <out.pcap> <out_truth.csv> [--seed N] [--scenario mvp|compare]
// Writes a trace and its ground-truth table. "mvp" (default): benign clients, a SYN sweep and a
// connect scan. "compare": every scan type, for comparing the SYN hint modes.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>

#include "tracegen/tracegen.h"

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: hp_tracegen <out.pcap> <out_truth.csv> [--seed N] [--scenario mvp|compare]\n");
        return 1;
    }
    std::uint32_t seed = 1;
    bool compare = false;
    for (int i = 3; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--seed") == 0) seed = static_cast<std::uint32_t>(std::strtoul(argv[i + 1], nullptr, 10));
        if (std::strcmp(argv[i], "--scenario") == 0) compare = std::strcmp(argv[i + 1], "compare") == 0;
    }

    const hp::wire::Trace t = compare ? hp::wire::make_compare_trace(seed) : hp::wire::make_mvp_trace(seed);
    std::ofstream pcap(argv[1], std::ios::binary), csv(argv[2]);
    if (!pcap || !csv) {
        std::fprintf(stderr, "cannot write output files\n");
        return 1;
    }
    hp::wire::write_pcap(t, pcap);
    hp::wire::write_truth_csv(t, csv);
    std::printf("seed %u: %zu packets, %zu labelled sources -> %s, %s\n", seed, t.packets.size(), t.truth.size(), argv[1],
                argv[2]);
    return 0;
}
