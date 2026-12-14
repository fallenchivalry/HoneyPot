# Project status against the plan

Checked against "Honeypot Project: 3-Way Split Plan", "Split A Contract and Assumptions" and
"Context and Design Rationale". `scripts/check.sh` passes 16 suites with GCC and Clang, and with
`-DHP_SANITIZE=ON -DHP_OWN_DS=ON`. MSVC results come from the team's own `scripts\check.bat` runs.

## Tiers

| Split | MVP | Target | Stretch |
| --- | --- | --- | --- |
| A: Core | Done | Done, except the AVL port set (replaced, see below) | Not started |
| B: Wire | Done | Done | Not started |
| C: Gateway | Done | Done | Not started |
| Merged system | Done: a scan from `attack_sim` ends at a decoy and shows in the dashboard; replay prints detections against ground truth | Done: precision and recall with a false-positive analysis, benchmark CSVs, trie ACL, LRU cap, full scan taxonomy, NAT table, FTP decoy, full dashboard, unit and integration tests | Not started |

Stretch items not built: graph clustering of scanners, `IRule` plug-ins, Bloom filter, config hot
reload (A); live capture, pcapng, fragment reassembly, ARP-spoof and DNS-tunnel heuristics, IPv6
(B); `iptables` DNAT validation, tarpit, admin console, SSH/DNS decoys (C).

## Plan and contract open items

| Item | Status |
| --- | --- |
| Trie ACL precedence | Allowlist always wins; a blocklist match is BLOCK with no strike and no expiry |
| Sweep moved to a sliding window | Done (LRU list of ports ordered by recency) |
| Slow sweep (was a stated blind spot: one port every 2 s stayed under 10 ports in 10 s) | Fixed. A second LRU list per source over a long window (`core.slow_sweep_distinct` = 15 distinct ports, `core.slow_sweep_window_s` = 300, `core.points_slow_sweep` = 60) fires `PORT_SWEEP` on its own, so `common/` (contract v1) is unchanged. `EvalTrace` and the explain record carry `slow_ports` and `slow` to tell the two apart; the console shows it as its own rule, SLOW SWEEP. Memory per source is bounded by the port count, not the window. Remaining limit: a scan slower than 15 ports per 5 minutes (one port every 20 s or slower) stays under any finite window; raise the window to move the line. Covered by engine tests, a slow attacker in the `compare` trace (10.0.0.76), and the gateway e2e check |
| Table-driven policy test | Done: `policy_matrix_states_by_events` in `split_a_core/tests/test_engine.cpp` |
| Remove the `core.syn_rate_per_window` fallback | Done; the old key is now ignored, and a test pins that |
| Owners for trap-port injection and `stat` records | `app/main.cpp` does both, in every mode |
| Dashboard off the trap port; non-fatal trap-port binds | Done (8088; `failed_ports()`). The day-one SSE spike now defaults to 8088 too |
| Hint spec and `wire.*` keys; `PcapFileSource` and `tracegen` to MVP | Done, and Target |
| Contract item 2: `--both` mixing time bases | `--both` runs the replay and the gateway with one engine each |
| Contract item 3: idle `tick` and heartbeat in gateway mode | Done (`run_once`, idle hook) |
| Contract item 4: REDIRECT on 2222/2323/3306/5432 | Banner decoy: ssh and telnet banners, mysql and postgres silent |
| Contract item 6: ground-truth CSV schema | Frozen and checked by a test |
| Contract item 7: `AUTH_ATTEMPT` in replay | FTP `530` replies to `PASS` become `AUTH_ATTEMPT` events |
| Contract item 9: "reported" brute-force behaviour | Confirmed in code and by engine tests (scenario 10 through a real pcap) |
| Containers seam (`-DHP_OWN_DS=ON`) | Split B's flow tracker and Split C's NAT table both switch to `hp::core::HashTable` (and `MinHeap` for B); a test requires identical output |
| Contract item 1: limit the trap rule to `PACKET` and `CONN_OPEN` | **Open (Split A).** The rule excludes only `AUTH_ATTEMPT`. Nothing sends `CONN_CLOSE` or `PAYLOAD_HINT` today, so it cannot misfire yet |
| Re-run anything measured before the guard-bug fix | **Team action.** Benchmark CSVs should come from a Release build after the fix |
| Both instructors' written approval for the shared system | **Team action**, before the reports |

## Where the build differs from the plan, and why

| Plan said | Built | Why it matters |
| --- | --- | --- |
| AVL tree for each source's ports | LRU list ordered by recency | Popping the oldest port as it leaves the window gives the sliding sweep window directly. Say so in the DSA report |
| `points_sweep = 40` (contract doc, golden scenario 3) | `config/honeypot.cfg` sets **60**; `EngineConfig` still defaults to 40 | With 60, a bare sweep reaches REDIRECT at the 10th port instead of WATCH at 10 and REDIRECT at 20. Split C's sweep demo relies on it. It also turns the immediate-mode false positive (`benign_multiport`) into a REDIRECT rather than a WATCH. Tests use the defaults; the console flags the difference in Debug, Config |
| Immediate mode counts each SYN flow once after the tracker exists | Every initial SYN, retransmits included (the contract doc's rule) | Counting once per flow missed a fixed-source-port SYN flood in the real engine |
| `ICMP_SWEEP` hint | Dropped, as the plan's cross-split notes decided | The engine ignores ICMP |

## Results worth quoting (generated traces, seed 1, this repo's config)

| Trace | Immediate SYN mode | Resolved SYN mode |
| --- | --- | --- |
| `mvp` (13 labelled sources) | every attack caught, no benign flagged | same |
| `compare` (19 labelled sources, every attack class, now incl. a slow sweep) | precision 0.92, recall 1.00, F1 0.96: the benign multi-port client is flagged | precision 1.00, recall 1.00 |
| Filtered SYN sweep latency (`compare`) | 0.9 s | 30.9 s (waits for the half-open timeout) |
| Slow SYN sweep latency (`compare`, one port every 2 s) | 28.0 s (the 15th port) | 28.0 s |

Reproduce with `hp_replay_eval data/traces/compare.pcap data/traces/compare_truth.csv --verify --compare`,
or the console's Debug, Evaluation tab.

## Added in the final tidy-up

- `hp_app --explain`, `--config`, `--set`, `--log` for every mode, and `--both`.
- `EvalTrace` in the engine (`last_eval()`): what each rule saw on the last event. It is bookkeeping
  only, and tests pin it to the decisions.
- `hp_replay_eval` reports precision, recall and F1, and both tools have `--json`.
- The presenter console (`app/console`) and its ctest smoke test.
- Version strings and comments that still said "scaffold" or "placeholder".
- Applied integration patches moved from `split_b_wire/` to `docs/history/`.
