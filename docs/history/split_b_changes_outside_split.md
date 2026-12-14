# Split B: changes outside `split_b_wire/`

Everything Split B needs that lives outside its own directory. There are three files, applied as three patches. Nothing in `common/` (the frozen contract), `split_a_core/` or `split_c_gateway/` was changed.

| File | Owner | Patch | Required? |
| --- | --- | --- | --- |
| `app/main.cpp` | Split A (`app` owner) | `app_replay_and_config.patch` | Yes, for `hp_app --replay` |
| `config/honeypot.cfg` | Shared, `wire.*` keys owned by Split B | `app_replay_and_config.patch`, `config_ftp_ports.patch` | Yes for the contract keys; the FTP line is optional |
| `CMakeLists.txt` (root) | Shared | `msvc_c4127.patch` | Only for a green `check.bat` on MSVC |

Apply from the repo root with `git apply --ignore-whitespace <patch>`. The flag is needed on Windows checkouts with CRLF line endings.

## 1. `app/main.cpp`: wire up `--replay`

This is SEAM 2 of the README (source): `PcapFileSource` replaces `ScriptedSource` for replay mode.

- **Includes:** adds `pcap/pcap_source.h` (inside `#ifdef HP_HAVE_B`) and `<memory>`.
- **New `run_replay(path)`:**
  - Loads `config/honeypot.cfg`.
  - Detector: `hp::core::Engine` when Split A is linked (`HP_HAVE_A`), otherwise the mock `ThresholdDetector`. The engine config gets `gw.trap_ports` copied in, because the engine never reads `gw.*` (contract doc, "Config keys"). Rejected ACL entries are printed.
  - Source: `wire::PcapFileSource` opened with `wire::SourceOptions::from_config(cfg)`.
  - Sink: `JsonlSink` to stdout (SEAM 3, unchanged).
  - With the Engine, a 1 s `Heartbeat` writes `stat` records.
  - Prints `replay: N events, M flagged decisions` to stderr. Returns 1 if the pcap can't be opened or ended early (truncated file), 2 if Split B isn't built.
- **`main()`:** `--replay <trace.pcap>` calls `run_replay`. `--replay` with no file prints a usage error and returns 2. `--gateway` and `--both` still say "not wired yet".
- **Usage text:** the `--replay` line now reads `<trace.pcap> Split B pcap source -> detector -> JSONL log on stdout`.
- **Not changed:** `run_demo` and SEAM 1 for `--demo`. `hp_app --demo` still exits 0.
- **Time base:** replay creates its own engine fed only by capture timestamps, so it never mixes clocks (contract open item 2).

## 2. `config/honeypot.cfg`: `wire.*` keys

Added in the Split B section. Only Split B reads them.

| Key | Default | Why |
| --- | --- | --- |
| `wire.verify_checksums` | `0` | Contract checklist. `1` turns a bad checksum into `MALFORMED`. Off for real captures, where checksum offload makes outgoing checksums look bad |
| `wire.syn_hint_mode` | `immediate` | Contract checklist. `resolved` reports only SYNs whose handshake fails |
| `wire.warmup_s` | `30` | Contract checklist. A bare ACK with no flow is ignored this long after trace start |
| `wire.tracker` | `1` | `0` restores the stateless MVP hints |
| `wire.udp_timeout_s` | `5` | Unanswered UDP becomes `UDP_PROBE` after this long |
| `wire.flow_idle_timeout_s` | `300` | A quiet established flow is forgotten |
| `wire.closed_linger_s` | `10` | Finished flows absorb trailing ACKs and retransmits |
| `wire.max_flows` | `100000` | Flow table cap |
| `wire.ftp_ports` | `21, 2121` | FTP ports watched for failed logins (`AUTH_ATTEMPT`). Separate one-line patch; the code uses this default if the line is missing |

Already present and unchanged: `wire.pcap_paced`, `wire.half_open_timeout_s`.

The first three keys are the ones the contract doc requires for the MVP. The other six belong to the Target-tier tracker and FTP watcher.

## 3. Root `CMakeLists.txt`: MSVC warning C4127

One flag added to the MSVC compile options:

```cmake
target_compile_options(${tgt} PRIVATE /W4 /wd4127 /permissive- /utf-8)
```

- **Why:** `common/tests/contract_test.cpp` (frozen) compares compile-time constants. MSVC at `/W4` reports C4127 ("conditional expression is constant"), and `check.bat` builds with warnings as errors, so the contract test fails on Windows. GCC doesn't warn, which is why it was never seen.
- **Effect:** none on GCC or Clang builds, and no code change.
- **Alternative:** skip the patch and run `scripts\check.bat -DHP_WERROR=OFF`. The cost is that warnings stop failing the build for every split.

## Not changed

- `common/` (contract v1), including `event.h`, `config.h`, `interfaces.h`, the mocks and `contract_test.cpp`.
- `app/pipeline.h` and `app/CMakeLists.txt`.
- `split_a_core/` and `split_c_gateway/`.
- `scripts/`, `spikes/`, `docs/`.

Split B's own `CMakeLists.txt` links `hp_core` only when Split A's real engine exists (`split_a_core/engine/engine.h`), for the real-engine tests and `hp_replay_eval`, and when `-DHP_OWN_DS=ON` is set. With Split A off, Split B still builds alone.
