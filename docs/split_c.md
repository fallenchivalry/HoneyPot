# Split C (gateway): how it works and how to run it

Owner: Uzair. Namespace `hp::gw`, library `hp_gateway`, everything under `split_c_gateway/`.

## What one connection goes through

```
attacker (127.0.0.2) --TCP--> gateway listening on 8080 / a trap port / a lure port
   1. accept()                       the OS already finished the 3-way handshake
   2. build an Event (CONN_OPEN)     src = client address, dport = port the client asked for
   3. detector.on_event(event)       -> Decision { ALLOW | WATCH | REDIRECT | BLOCK, expires }
   4. route it
        ALLOW / WATCH  -> connect to the real service (127.0.0.1:18080) and copy bytes both ways
        REDIRECT       -> a decoy answers inside the gateway (HTTP login page / FTP / banner)
        BLOCK          -> close with a RST
   5. when the connection ends, write a `conn` record to the log
```

Plain TCP connects to a listening port are all a user-space program can see. A sweep over
ports nobody listens on is invisible to it (that is Split B's job in replay mode). That is
why the gateway also listens on a **lure range** (`gw.lure_range`, ports 7001-7030): a
scanner walking those ports gives the detector 10+ distinct destination ports. A scanner that spaces
its probes out (`attack_sim.py slow`, one port every 2 s) never has 10 ports inside the 10 s window,
but the engine's long-window rule (`core.slow_sweep_*`: 15 distinct ports in 5 minutes) redirects it at
the 15th port. `e2e_check.py` covers this too.

## Read the code in this order

| # | File | What to learn there |
| --- | --- | --- |
| 1 | `net_compat/net_compat.h` | the only socket calls the project uses (socket, bind, listen, accept, recv, send, poll) |
| 2 | `decoy/responder.h` | a decoy is just "bytes in, bytes out", no sockets |
| 3 | `decoy/http_decoy.cpp`, `ftp_decoy.cpp`, `banner_decoy.cpp` | the three fake servers |
| 4 | `nat/nat_table.h` | connection table + sticky decisions |
| 5 | `gateway.h`, then `gateway.cpp` | `run_once()` is the poll loop; `on_client()` is the routing; `pump()` moves bytes |
| 6 | `tests/test_gateway.cpp` | each test is a scenario in plain words |
| 7 | `app/main.cpp` (`run_gateway`) | how it all gets plugged in |

## Run the demo (3 terminals, from the repo root)

```
scripts/check.sh                                            # build + all tests
build/bin/hp_app --gateway --log data/gateway.jsonl         # terminal 1: the gateway
python3 split_c_gateway/dashboard/server.py --log data/gateway.jsonl    # terminal 2, open http://127.0.0.1:8088
python3 split_c_gateway/attack_sim/attack_sim.py benign     # terminal 3, then try the others:
python3 split_c_gateway/attack_sim/attack_sim.py scan       # trap port -> redirected at once
python3 split_c_gateway/attack_sim/attack_sim.py sweep      # real page for ports 1-9, decoy from the 10th
python3 split_c_gateway/attack_sim/attack_sim.py brute      # FTP guesses show up under "Decoy captures"
python3 split_c_gateway/attack_sim/attack_sim.py burst      # 60 connections at once
```

A flagged source stays flagged for 60 s (mock detector). Use `--src 127.0.0.7` to attack as a new "machine".
Open Wireshark on the loopback interface to see the handshakes, the RST for BLOCK, and the FIN/RST
differences. `data/gateway.jsonl` is the log the dashboard reads.

## Plan items and where they are

| Plan item (MVP / Target) | Done in |
| --- | --- |
| net_compat | `net_compat/` |
| Gateway: trap ports, real-service routing, BLOCK | `gateway.cpp` |
| Real service stub | `decoy/real_service.cpp` (runs inside the gateway on `gw.real_port`) |
| HTTP decoy (logs /admin, user agents, logins) | `decoy/http_decoy.cpp` |
| FTP decoy (USER/PASS rejected, AUTH_ATTEMPT) | `decoy/ftp_decoy.cpp` + `drain_captures()` in `gateway.cpp` |
| NAT table: idle timeout, byte counters, sticky decision until `expires` | `nat/nat_table.*` |
| JSONL log (`conn`, `decoy`; `event`, `decision` mirrored from run_pipeline) | `gateway.cpp` |
| Dashboard: feed, flagged sources, counters, captures, rule breakdown | `dashboard/` |
| attack_sim: scan, sweep, slow sweep (caught by the long window), brute force, benign, burst | `attack_sim/attack_sim.py` |
| Gateway integration tests + end-to-end | `tests/`, `attack_sim/e2e_check.py` (ctest `gateway_e2e`) |

Not done (stretch): iptables DNAT validation, tarpit, admin console, SSH/DNS decoys.

## Checklist from "Split A Contract and Assumptions"

| Requirement | How it is met |
| --- | --- |
| CONN_OPEN on every accept, TCP, `src` = client, `ts` from IClock | `Gateway::on_client` |
| `dport` = port the client asked for, not the decoy's | event is built from the listener's port |
| AUTH_ATTEMPT once per failed login (FTP and HTTP POST), `aux` = attempt number | `drain_captures` |
| No CONN_CLOSE / PAYLOAD_HINT to the detector | never sent (a test checks it) |
| Ban end comes from `Decision.expires`, no second timer | NAT table stores the detector's own `expires` |
| A decoy connection stays on the decoy | route is fixed when the connection is accepted |
| `tick(now)` on every idle timeout (and every second when busy) | `run_once`; `set_idle_hook` is where `heartbeat.poll(now)` goes |
| Unbound trap port is non-fatal and reported | `failed_ports()`, printed at start-up |
| Open item 4: what a REDIRECT on 2222/2323/3306/5432 gets | banner decoy: ssh and telnet banner, mysql/postgres silent; first bytes logged, then it hangs up |

## Things your teammates need to know

- `app/main.cpp`: only the `--gateway` branch, `run_gateway()` and the usage text changed. SEAM 1 and SEAM 3 are marked there.
- `config/honeypot.cfg`: new `gw.*` keys (lure_range, real_port, real_stub, bind_ip, idle_timeout_s, max_sessions). Split A's engine copies `gw.trap_ports` itself.
- `.gitignore`: `data/*.jsonl` added so logs are not committed.
- The dashboard defaults to port **8088** because 8000 and 8001 are trap ports.
- The Split A zip I received contained only the scaffold (`hp_core` is still a placeholder), so the gateway was tested with `ThresholdDetector`. Swapping in the engine is the one-line SEAM 1 edit. The engine's brute-force rule (5 AUTH_ATTEMPT in 30 s) cannot be seen with the mock; test it when the engine lands.
- B and C "std-backed tables": `NatTable` uses `std::unordered_map`; swap in `hp::core::HashTable` at the two members marked in `nat_table.h` once Split A's API exists.

## Limits worth stating in the report

- User-space only: the handshake is completed before the detector is asked, so BLOCK is "accept then reset", not "drop the SYN". The `iptables` stretch item would fix that.
- Single thread, `poll()`; at most `gw.max_sessions` (256) open connections, extra ones are closed straight away.
- The real-service stub listens on loopback `gw.real_port`, so on the same machine it can be reached without the gateway. In a real deployment it sits on another host.
- Decoys store attempted usernames and passwords in the log. Say so in the ethics section; everything is loopback or private only.
- Windows: written against Winsock through `net_compat` but only built and tested on Linux (gcc and clang) here. Run `scripts\check.bat` and note the result in `docs/spikes.md`.
