# Day-one spikes

Each takes under an hour. Every member runs 1-3 on their own machine and records the result.

| # | Spike | Command | Pass looks like | Alice | Bob | Carol |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Everyone builds and tests | `scripts/check.sh` or `scripts\check.bat` | `CHECK OK`, 5 tests passed | | | |
| 2 | Distinct loopback sources | `build/bin/spike_loopback_alias` (Windows: `build\bin\Release\spike_loopback_alias.exe`) | `ALL PASS` | | | |
| 3 | Wireshark capture is classic pcap | Save a capture as "Wireshark/tcpdump - pcap", then `spike_pcap_header file.pcap` | `classic pcap`, exit 0 (exit 2 = pcapng, re-save) | | | |
| 4 | Log reaches a browser | `build/bin/hp_app --demo > feed.jsonl` then `python spikes/sse_tail.py --log feed.jsonl` and open http://localhost:8000 | Lines appear in the page | | | |

Replace the names in the header row with the three members.

## If spike 2 fails

All attackers would look like 127.0.0.1 and per-source detection could not be demonstrated on one
machine. Fall back to a second laptop or a VM as the attacker (and note it in the report).

## Results

Record machine, OS, compiler and any surprises here so the team has one place to look.

### uzair:
all spike tests were successful
OS: Fedora Linux
