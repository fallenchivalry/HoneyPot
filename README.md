# Honeypot: detection and redirection (CN + DSA project)

Three C++17 libraries that meet only at a frozen contract (`common/`). Each split builds
and tests alone; integration is a few lines in `app/main.cpp`.

| Split | Directory | Library | Owner |
| --- | --- | --- | --- |
| A: Core (data structures + detection engine) | `split_a_core/` | `hp_core`, namespace `hp::core` | HAMZA AHMAD |
| B: Wire (parsing, pcap, TCP tracking, trace generator) | `split_b_wire/` | `hp_wire`, namespace `hp::wire` | WALI UR REHMAN |
| C: Gateway (redirection, decoys, dashboard, attack sim) | `split_c_gateway/` | `hp_gateway`, namespace `hp::gw` | UZAIR NADEEM |

What each plan item became, and where the build diverges from the plan: `docs/STATUS.md`.

## Quick start

```
scripts/check.sh            # Linux / macOS / WSL2
scripts\check.bat           # Windows (Visual Studio or Build Tools + CMake 3.16+)
```

This configures, builds with warnings as errors, and runs every test (16 suites). Run it before
every merge. To work on one split only: `scripts/check.sh -DHP_BUILD_B=OFF -DHP_BUILD_C=OFF`.
To run Split B's tracker and Split C's NAT table on Split A's own structures: add `-DHP_OWN_DS=ON`.

## Presenting: the console

```
python3 app/console/server.py          # then open http://127.0.0.1:8090
```

A live picture of the engine at work: every event travels from its source through the decision
engine to the real service, a decoy or blocked, coloured by decision, with the rule that fired
lighting up on the engine. Around it: threat meters that decay, captured decoy credentials, a
Wireshark-style packet stream, and each source's story (score over time, rules and points, the
event decoded field by field). **Simulate attack** starts the gateway and attacks it from
loopback; **Recorded** plays a generated capture through the real engine. **Debug** (or D) holds
the raw log, rule counters, config, engine internals, ground-truth evaluation and the test suite.
Standard library only, loopback only. The run sheet is `docs/presenting.md`.

## Running the pieces by hand

```
build/bin/hp_app --demo                                   # mock-free smoke run of the pipeline
build/bin/hp_tracegen data/traces/compare.pcap data/traces/compare_truth.csv --scenario compare
build/bin/hp_app --replay data/traces/compare.pcap --explain --set wire.syn_hint_mode=resolved
build/bin/hp_replay_eval data/traces/compare.pcap data/traces/compare_truth.csv --verify --compare
build/bin/hp_pcap_stats data/traces/compare.pcap          # protocol mix, handshakes, DNS, ARP
build/bin/hp_app --gateway --log data/gateway.jsonl       # gateway; Split C's dashboard:
python3 split_c_gateway/dashboard/server.py --log data/gateway.jsonl   # http://127.0.0.1:8088
python3 split_c_gateway/attack_sim/attack_sim.py scan     # scan, sweep, slow (caught by the long window), brute, benign, burst
```

On Windows with Visual Studio the programs are in `build\bin\Release\`. `hp_app --help` lists
every mode and option. Every mode takes `--config`, `--set key=value`, `--log` and `--explain`.

## Rules (they are what makes merging painless)

1. Edit only your own directory. `common/` is frozen: a change needs all three members'
   approval, an updated golden value in `common/tests/contract_test.cpp` in the same
   commit, and a version bump here (currently **contract v1**).
2. Stay in your namespace (`hp::core`, `hp::wire`, `hp::gw`). No globals or singletons.
3. Single-threaded. Time comes only from `IClock` or `Event::ts`, never `std::chrono`.
4. No OS headers in A or B. Only C touches sockets, through `net_compat`.
5. Never cast structs onto bytes; read and write fields explicitly (endianness, padding).
6. Config keys are prefixed `core.`, `wire.`, `gw.`. Never read another split's keys.
7. The mocks in `common/mocks/` (`ScriptedSource`, `SimClock`, `ThresholdDetector`, `JsonlSink`,
   `VectorSink`, `NullSink`) still stand in when a split is built without its neighbours.

## Integration seams (all wired)

| Seam | With the split missing | Wired to |
| --- | --- | --- |
| Detector (`app/main.cpp`, SEAM 1) | `ThresholdDetector` | `hp::core::Engine` |
| Source (SEAM 2) | `ScriptedSource` | `wire::PcapFileSource` (`--replay`) / `gw::Gateway` (`--gateway`); `--both` runs both, one engine each |
| Sink (SEAM 3) | `JsonlSink` | no change |
| Containers | std-backed tables (template parameter / `NatMap`) | `hp::core::HashTable`, `MinHeap` via `-DHP_OWN_DS=ON` |

## Layout

```
common/            contract v1: types, event, decision, names, log, interfaces, config,
                   hp_test.h, mocks/, tests/contract_test.cpp
split_a_core/      ds/ engine/ bench/ tests/
split_b_wire/      parser/ pcap/ tcp_track/ tracegen/ tools/ tests/
split_c_gateway/   net_compat/ gateway/ nat/ decoy/ dashboard/ attack_sim/ tests/
app/               pipeline.h (source -> detector -> log), main.cpp (modes, seams),
                   explain.h (--explain records), console/ (presenter console)
config/            honeypot.cfg
docs/              STATUS.md, presenting.md, split_c.md, spikes.md, history/
spikes/            day-one checks (see docs/spikes.md)
scripts/           check.sh, check.bat
```

When you add a `.cpp` to a split, add it to that split's `CMakeLists.txt` library list.

## Log schema (what the dashboards read)

One JSON object per line with `t` (microseconds) and `type`. `event` records are written
by the pipeline with fields `kind, src, dst, sport, dport, proto, flags, hint`;
`decision`: `src, action, reason, score, expires`. Gateway and decoys add `conn`
(`src, client_port, dport, route, bytes`) and `decoy` (`src, service, detail`);
the engine adds `stat` (and `top` when `core.top_n` > 0). The golden strings in the contract test
pin the first two.

With `--explain` the app also writes three debugging record types, all additive (the contract
schema is unchanged and Split C's dashboard ignores them):

| `type` | Written | Fields |
| --- | --- | --- |
| `config` | once per engine, at start | thresholds, points, windows, bans, trap ports, SYN hint mode, run mode |
| `explain` | after every event | `src, dport, kind, hint, path` (rules, sticky, acl), `score_before, score, action, reason, fired, cap, probe, ports, syn, auth, strikes, expires` |
| `ds` | once a second of event time | `tracked_sources, table_slots, load_factor, pending_expiries, approx_bytes` |

In `explain`, a counter is `-1` when its rule did not run on that event, and `cap` names the
escalation rule that held the action below what the score alone would give.
