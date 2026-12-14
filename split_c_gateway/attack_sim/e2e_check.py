#!/usr/bin/env python3
"""End-to-end check of the whole Split C story (also run by ctest as `gateway_e2e`).

    python3 split_c_gateway/attack_sim/e2e_check.py build/bin/hp_app

It writes a throw-away config with free ports, starts `hp_app --gateway`, runs attack_sim
scenarios against it and then reads the JSONL log. Exit code 0 = the "done when" of the plan holds:
  - a port scan ends at a decoy, the decision is logged,
  - a sweep of the lure ports is caught at the 10th port,
  - a slow sweep (1.2 s apart, under the fast rule's rate) is caught by the long-window rule,
  - FTP guesses are captured,
  - a benign client is never redirected.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SIM = os.path.join(HERE, "attack_sim.py")


def free_ports(n):
    socks, ports = [], []
    for _ in range(n):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        socks.append(s)
        ports.append(s.getsockname()[1])
    for s in socks:
        s.close()
    return ports


def free_run(n):
    """n consecutive free ports (the lure range is a range)."""
    import random
    for _ in range(200):
        base = random.randint(20000, 60000)
        socks = []
        try:
            for p in range(base, base + n):
                s = socket.socket()
                s.bind(("127.0.0.1", p))
                socks.append(s)
            return base
        except OSError:
            pass
        finally:
            for s in socks:
                s.close()
    sys.exit("could not find a free port range")


def sim(cfg, *args):
    out = subprocess.run([sys.executable, SIM, "--config", cfg] + list(args),
                         capture_output=True, text=True, timeout=120)
    print(out.stdout.strip())
    if out.returncode != 0:
        print(out.stderr.strip())
    return out


failures = []


def check(ok, what):
    print(("  ok    " if ok else "  FAIL  ") + what)
    if not ok:
        failures.append(what)


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: e2e_check.py <path to hp_app>")
    app = sys.argv[1]
    service, trap1, trap2, http_decoy, ftp_decoy, real = free_ports(6)
    lure = free_run(12)

    tmp = tempfile.mkdtemp(prefix="hp_e2e_")
    cfg = os.path.join(tmp, "e2e.cfg")
    log = os.path.join(tmp, "e2e.jsonl")
    with open(cfg, "w") as f:
        f.write("gw.service_ports = %d\ngw.trap_ports = %d, %d\ngw.decoy_http_port = %d\n"
                "gw.decoy_ftp_port = %d\ngw.real_port = %d\ngw.lure_range = %d-%d\n"
                "core.port_sweep_distinct = 10\n"
                "core.points_sweep = 60\n"
                "core.slow_sweep_distinct = 12\ncore.slow_sweep_window_s = 60\ncore.points_slow_sweep = 60\n" % (service, trap1, trap2, http_decoy, ftp_decoy, real, lure, lure + 11))

    gw = subprocess.Popen([app, "--gateway", "--config", cfg, "--log", log, "--seconds", "120"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(50):  # wait until the service port answers
            try:
                socket.create_connection(("127.0.0.1", service), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            sys.exit("gateway did not come up")

        print("== benign client")
        out = sim(cfg, "benign", "--src", "127.0.0.9", "--count", "3")
        check("REAL=3" in out.stdout and out.returncode == 0, "benign client always gets the real service")

        print("== port scan")
        out = sim(cfg, "scan", "--src", "127.0.0.2", "--delay", "0")
        check("first redirected to a decoy at port %d" % trap1 in out.stdout, "scan is redirected at the first trap port")

        print("== lure sweep")
        out = sim(cfg, "sweep", "--src", "127.0.0.3", "--delay", "0")
        check("first redirected to a decoy at port %d" % (lure + 9) in out.stdout, "sweep is redirected at the 10th distinct port")

        print("== slow lure sweep (1.2 s apart: at most 9 ports per 10 s, so the fast rule never fires)")
        out = sim(cfg, "slow", "--src", "127.0.0.4", "--delay", "1.2")
        check("first redirected to a decoy at port %d" % (lure + 11) in out.stdout,
              "slow sweep is redirected at the 12th distinct port by the long-window rule")

        print("== ftp brute force")
        out = sim(cfg, "brute", "--src", "127.0.0.5", "--count", "3")
        check(out.stdout.count("530 Login incorrect") == 3, "ftp decoy rejects every guess")

        print("== benign again, after all that")
        out = sim(cfg, "benign", "--src", "127.0.0.10", "--count", "2")
        check("REAL=2" in out.stdout, "a second benign client is still never redirected")
    finally:
        gw.terminate()
        gw.wait(timeout=10)

    print("== log")
    recs = [json.loads(line) for line in open(log)]
    by_src = {}
    for r in recs:
        by_src.setdefault(r.get("src"), []).append(r)
    check(any(r["type"] == "decision" and r["reason"] == "TRAP_HIT" for r in by_src.get("127.0.0.2", [])),
          "scanner has a REDIRECT / TRAP_HIT decision in the log")
    check(any(r["type"] == "decision" and r["reason"] == "PORT_SWEEP" for r in by_src.get("127.0.0.3", [])),
          "sweeper has a REDIRECT / PORT_SWEEP decision in the log")
    check(any(r["type"] == "decision" and r["reason"] == "PORT_SWEEP" for r in by_src.get("127.0.0.4", [])),
          "slow sweeper has a REDIRECT / PORT_SWEEP decision in the log")
    check(sum(1 for r in by_src.get("127.0.0.5", []) if r["type"] == "decoy" and "pass=" in r["detail"]) == 3,
          "all 3 ftp guesses are in the log as decoy records")
    for benign in ("127.0.0.9", "127.0.0.10"):
        rs = by_src.get(benign, [])
        check(rs and all(r["type"] != "decision" for r in rs) and all(r.get("route", "real") == "real" for r in rs),
              "%s has no decision records and only real routes" % benign)
    check(all(r["type"] in ("event", "decision", "conn", "decoy", "stat") for r in recs), "only known record types in the log")

    print("PASS" if not failures else "FAILED: %d check(s)" % len(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
