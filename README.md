# Honeypot: detection and redirection (CN + DSA project)

Three C++17 libraries that meet only at a frozen contract (`common/`). Each split builds
and tests alone; integration is a few lines in `app/main.cpp`.

| Split | Directory | Library | Owner |
| --- | --- | --- | --- |
| A: Core (data structures + detection engine) | `split_a_core/` | `hp_core`, namespace `hp::core` | |
| B: Wire (parsing, pcap, TCP tracking, trace generator) | `split_b_wire/` | `hp_wire`, namespace `hp::wire` | |
| C: Gateway (redirection, decoys, dashboard, attack sim) | `split_c_gateway/` | `hp_gateway`, namespace `hp::gw` | UZAIR NADEEM |

Fill in the owners, then see the full plan in the shared doc.

## Quick start

```
scripts/check.sh            # Linux / macOS / WSL2
scripts\check.bat           # Windows (Visual Studio or Build Tools + CMake 3.16+)
```

This configures, builds with warnings as errors, and runs every test. Run it before every
merge. To work on one split only: `scripts/check.sh -DHP_BUILD_B=OFF -DHP_BUILD_C=OFF`.
Run the mock pipeline: `build/bin/hp_app --demo`.

## Rules (they are what makes merging painless)

1. Edit only your own directory. `common/` is frozen: a change needs all three members'
   approval, an updated golden value in `common/tests/contract_test.cpp` in the same
   commit, and a version bump here (currently **contract v1**).
2. Stay in your namespace (`hp::core`, `hp::wire`, `hp::gw`). No globals or singletons.
3. Single-threaded. Time comes only from `IClock` or `Event::ts`, never `std::chrono`.
4. No OS headers in A or B. Only C touches sockets, through `net_compat`.
5. Never cast structs onto bytes; read and write fields explicitly (endianness, padding).
6. Config keys are prefixed `core.`, `wire.`, `gw.`. Never read another split's keys.
7. Until the real neighbor exists, use the mocks in `common/mocks/`:
   `ScriptedSource`, `SimClock`, `ThresholdDetector`, `JsonlSink`, `VectorSink`, `NullSink`.

## Integration seams (the only edits needed to merge)

| Seam | Today | After |
| --- | --- | --- |
| Detector (`app/main.cpp`, SEAM 1) | `ThresholdDetector` | `hp::core::Engine` |
| Source (SEAM 2) | `ScriptedSource` | `wire::PcapFileSource` (replay) / `Gateway` (gateway mode) |
| Sink (SEAM 3) | `JsonlSink` | no change |
| Containers | B and C use std-backed tables (template parameter) | `hp::core::HashTable`, `MinHeap` via `-DHP_OWN_DS=ON` |

## Layout

```
common/            contract v1: types, event, decision, names, log, interfaces, config,
                   hp_test.h, mocks/, tests/contract_test.cpp
split_a_core/      ds/ engine/ bench/ tests/        (core.h/.cpp is a placeholder)
split_b_wire/      parser/ pcap/ tcp_track/ tracegen/ tools/ tests/   (wire.h/.cpp placeholder)
split_c_gateway/   net_compat/ gateway/ nat/ decoy/ dashboard/ attack_sim/ tests/
app/               pipeline.h (source -> detector -> log), main.cpp (modes, seams)
config/            honeypot.cfg
spikes/            day-one checks (see docs/spikes.md)
scripts/           check.sh, check.bat
```

When you add a `.cpp` to a split, add it to that split's `CMakeLists.txt` library list.

## Log schema (what the dashboard reads)

One JSON object per line with `t` (microseconds) and `type`. `event` records are written
by the pipeline with fields `kind, src, dst, sport, dport, proto, flags, hint`;
`decision`: `src, action, reason, score, expires`. Gateway and decoys add `conn`
(`src, client_port, dport, route, bytes`) and `decoy` (`src, service, detail`);
the engine adds `stat`. The golden strings in the contract test pin the first two.
