# Presenting the honeypot

Everything below runs from the console, so nothing needs typing in front of the room.

## Before the session (five minutes)

1. Build and test: `scripts/check.sh` (Windows: `scripts\check.bat`). It must end in `CHECK OK`.
2. Start the console from the repo root: `python3 app/console/server.py`, then open
   http://127.0.0.1:8090. On a Visual Studio build it finds `build\bin\Release` by itself; if it
   says the programs are missing, pass `--bin build\bin\Release`.
3. Press **Recorded** once. The first time, it generates the `compare` capture and replays it
   through the engine (a few seconds); after that it opens at once.
4. Close anything listening on 8080, 2222, 2323, 3306, 5432, 8000, 8001, 7001-7030, 9080, 2121
   or 18080 (a local MySQL or PostgreSQL takes 3306 or 5432; the gateway skips such a port and says
   so in Debug, System, and that trap port then never fires).

The console works offline: without internet it falls back from IBM Plex to the system fonts.

## What is on the screen

- **Top bar.** Live or Recorded; in Recorded, play and pause, restart, a scrub bar and the speed.
  **Simulate attack** on the right; **Debug** (or the D key) opens the technical panel.
- **Headline numbers.** The engine's own `stat` counters with a sparkline of each: events judged,
  sources tracked, allowed, watched, sent to a decoy, blocked, password attacks, bans expired.
- **The flow (the big picture).** Each source has a lane on the left. Every event travels as a
  light into the decision engine, is judged, and leaves in its decision's colour towards the real
  service (green), a decoy (violet) or blocked (red). The ring around the engine has one segment
  per rule; a segment lights up when that rule fires, and the points rise above the engine
  ("+60 port sweep, 127.0.3.5 sent to a decoy"). A banned source wears its decision on its lane
  with the seconds left. Click a source to open its story.
- **Threat levels.** One meter per source, with the WATCH, decoy and BLOCK thresholds marked.
  The meter drains as the score decays (0.5 points a second); while a ban holds, it stays full and
  counts down. The thin line under it is the last minute: a coloured mark wherever a rule fired.
- **Caught in the decoys.** What attackers typed: FTP usernames and passwords, HTTP requests,
  banner probes. Live mode only; a recording has no decoys to talk to.
- **Packet stream.** Wireshark-style: number, time, source, port, protocol, what happened, the
  decision and the rule. A row where a rule fired is highlighted; "banned" means a sticky ban
  repeated the decision without running the rules.
- **Source story.** Opens from a stream row, a meter or a lane: where its traffic went, its score
  over time with each rule firing marked, the list of firings with their points, and the selected
  event decoded field by field (TCP flags bit by bit, the engine's counters, the decision), with a
  plain-language "Why". Esc closes it.

## A ten-minute run

1. **Point at the empty screen.** "Waiting for traffic": the engine is idle.
2. **Simulate attack, Full attack demo.** It starts the honeypot (the Live dot turns green) and
   runs a normal user, a port scan, a port sweep and a password attack over about 25 seconds.
   Each attack comes from a fresh 127.x address, so every run starts clean.
   - The normal user's lights go to the real service and stay green.
   - The scanner hits a trap port: the TRAP segment lights, "+60 trap port", its lane turns violet
     and everything it sends after that goes to the decoy.
   - The sweep climbs through ports; at the 10th, SWEEP lights and it is diverted. (Run **Slow sweep**
     on its own to see SLOW SWEEP light at the 15th port instead, about 28 s in.)
   - The password attack fills "Caught in the decoys" with the passwords it tries; BRUTE lights at
     the 5th failure. Password guessing alone keeps it at the decoy, never BLOCK, so credentials
     keep being captured.
3. **Click the sweep's highlighted row.** The story: the score chart with "+60 SWEEP", and the
   decoded event: "ports in window 10 of 10", score 0 to 60, REDIRECT until +60 s, and the Why.
4. **Recorded.** A capture with every attack type, played through the parser and the real engine
   (offline, no network). At 16× the scans, forged-flags packets (FIN, NULL, XMAS) and the SYN
   flood go by in a minute (the slow sweep at the end of the capture is caught at 28 s); meters drain visibly as scores decay; scrub back to any moment.
5. **Press D.** The engine without the presentation layer:
   - **Log**: the raw JSONL records as they arrive, filterable by type.
   - **Rules**: how often each rule fired, decisions, the parser's probe hints, parse errors,
     update latency and frame time.
   - **Engine** (for the DSA side): tracked sources against the LRU cap, table slots and load
     factor, bytes per source, the ban heap's pending expiries, and decay timing.
   - **Config**: the values in force, with each difference from the contract doc flagged.
   - **Evaluation**: precision, recall and F1 against ground truth in both SYN modes, per source.
     Resolved mode removes the multi-port client's false positive; the price is latency (the
     silently filtered sweep is caught after about 31 s instead of under 1 s).
   - **System**: the build, Run the test suite (each suite listed as it passes), every command the
     console ran with its output, and any log to open.

## Questions to expect, and where the answer is

| Question | Show |
| --- | --- |
| Why REDIRECT and not BLOCK on the first offence? | A story whose score passed 90: the Why says "a first offence never blocks" |
| Can a forged packet get an innocent address blocked? | Recorded, a FIN or NULL source: one packet only reaches WATCH ("its sender can be spoofed") |
| Why two SYN modes? | Debug, Evaluation: precision against latency, from the run |
| How do you know the parser is right? | `hp_pcap_stats` on the same file against Wireshark's Protocol Hierarchy (`docs/STATUS.md`) |
| Does the slow sweep get caught? | Simulate attack, Slow sweep: one port every 2 s never trips the fast rule (10 ports in 10 s), but the long-window rule (15 distinct ports in 5 min, `core.slow_sweep_*`) fires at the 15th port, about 28 s in. In Recorded it is the last attacker, 10.0.0.76. Honest limit: slower than one port every 20 s stays under any finite window; raise `core.slow_sweep_window_s` to move the line, it costs no extra memory |
| Why does a sweep redirect at the 10th port with +60, not +40? | Debug, Config: `points_sweep` is 60 here, flagged against 40 in the contract doc |
| How much memory does a source cost? | Debug, Engine: bytes per source and the LRU cap |
| Where is this decision in the code? | `split_a_core/engine/engine.h`, `on_event`; the Why follows its order |

## If something goes wrong

- **A scenario says it cannot use 127.0.x.x**: on macOS run `sudo ifconfig lo0 alias 127.0.x.x`.
  Windows and Linux accept the whole 127.0.0.0/8 range (day-one spike 2).
- **"the scan scenario is still running"**: each scenario runs once at a time; wait a few seconds.
- **The flow moves but stories have no Why**: the open log has no explain records. Logs from Split
  C's own dashboard or from `hp_app` without `--explain` still show the stream and the numbers.
- Starting the honeypot again clears its log for a clean run.
