#!/usr/bin/env python3
"""attack_sim: a lab-only attacker for the honeypot gateway. Standard library only.

    python3 split_c_gateway/attack_sim/attack_sim.py scan
    python3 split_c_gateway/attack_sim/attack_sim.py sweep --src 127.0.0.3

Scenarios
    scan    hit the service port and every trap port, fast (a trap hit gets you redirected at once)
    sweep   walk the lure port range one by one (no trap port: only the port-sweep rule can catch it)
    slow    the same walk, but 2 s apart: stays under the 10-ports-in-10-s rule, and is caught by
            the long-window rule instead (15 distinct ports within 5 minutes, at the 15th port)
    brute   guess FTP passwords against the FTP decoy
    benign  a normal client asking the service for its page; it must never be redirected
    burst   many connections at once from one source (load test)

Every client socket is bound to its own 127.x.x.x address (--src), so the gateway sees
different "machines" even though everything runs on one computer.

Safety: it refuses any target or source address that is not loopback or private.
"""
import argparse
import ipaddress
import os
import socket
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(HERE, "..", "..", "config", "honeypot.cfg")


# ---- config (same file the gateway reads) ---------------------------------------------------

def read_config(path):
    values = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0]
                if "=" in line:
                    key, val = line.split("=", 1)
                    values[key.strip()] = val.strip()
    except OSError:
        pass
    return values


def ports_of(values, key, default):
    out = []
    for tok in values.get(key, "").split(","):
        tok = tok.strip()
        if tok.isdigit():
            out.append(int(tok))
    return out or default


def lure_range(values):
    text = values.get("gw.lure_range", "7001-7030")
    try:
        a, b = text.split("-")
        return list(range(int(a), int(b) + 1))
    except ValueError:
        return []


# ---- safety ---------------------------------------------------------------------------------

def require_private(name, text):
    if text == "localhost":
        text = "127.0.0.1"
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        sys.exit("refusing %s %r: not an IP address" % (name, text))
    if not (ip.is_loopback or ip.is_private):
        sys.exit("refusing %s %s: attack_sim only talks to loopback or private addresses" % (name, text))
    return text


# ---- one connection -------------------------------------------------------------------------

def open_from(host, port, src, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.bind((src, 0))
    except OSError as e:
        s.close()
        sys.exit("cannot use %s as the source address (%s). On macOS run: sudo ifconfig lo0 alias %s" % (src, e, src))
    s.connect((host, port))
    return s


def read_some(s, wait):
    s.settimeout(wait)
    try:
        return s.recv(4096)
    except socket.timeout:
        return b""
    except OSError:
        return b""


def classify(data):
    """What answered us? REAL service or a DECOY, judged by what it said."""
    if data.startswith(b"HTTP/"):
        if b"Internal Portal" in data:
            return "REAL", "real service (Internal Portal)"
        if b"Admin Console" in data:
            return "DECOY", "decoy http login page"
        return "OTHER", "http: " + data.split(b"\r\n", 1)[0].decode("ascii", "replace")
    if data.startswith(b"220") and b"FTP" in data:
        return "DECOY", "decoy ftp server"
    if data.startswith(b"SSH-"):
        return "DECOY", "decoy ssh banner"
    if b"login:" in data:
        return "DECOY", "decoy telnet prompt"
    if not data:
        return "SILENT", "connected, got nothing back"
    return "OTHER", repr(data[:40])


def probe(host, port, src, timeout=2.0):
    """Connect, listen for a banner, otherwise ask for a web page. Returns (kind, text)."""
    try:
        s = open_from(host, port, src, timeout)
    except ConnectionRefusedError:
        return "CLOSED", "connection refused"
    except OSError as e:
        return "ERROR", str(e)
    try:
        data = read_some(s, 0.3)  # servers like ftp/ssh/telnet speak first
        if not data:
            try:
                s.sendall(b"GET / HTTP/1.1\r\nHost: target\r\nUser-Agent: attack_sim/1.0\r\n\r\n")
            except OSError:
                return "RESET", "connection reset"
            data = read_some(s, timeout)
        return classify(data)
    finally:
        s.close()


# ---- scenarios ------------------------------------------------------------------------------

def walk(host, ports, src, delay):
    counts = {}
    first_decoy = None
    for port in ports:
        kind, text = probe(host, port, src)
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "DECOY" and first_decoy is None:
            first_decoy = port
        print("  %s -> :%-5d %-7s %s" % (src, port, kind, text))
        if delay:
            time.sleep(delay)
    return counts, first_decoy


def summary(counts, first_decoy):
    parts = ["%s=%d" % (k, v) for k, v in sorted(counts.items())]
    print("result: " + ", ".join(parts))
    if first_decoy is not None:
        print("result: first redirected to a decoy at port %d" % first_decoy)
    else:
        print("result: never redirected")


def run_scan(a, cfg):
    ports = ports_of(cfg, "gw.service_ports", [8080]) + ports_of(cfg, "gw.trap_ports", [2222])
    print("scan from %s: %d ports" % (a.src, len(ports)))
    summary(*walk(a.host, ports, a.src, a.delay if a.delay is not None else 0.05))


def run_sweep(a, cfg, default_delay):
    ports = lure_range(cfg)
    if not ports:
        sys.exit("no gw.lure_range in the config, nothing to sweep")
    delay = a.delay if a.delay is not None else default_delay
    print("%s from %s: %d lure ports, %.2fs apart" % ("slow sweep" if delay >= 1.5 else "sweep", a.src, len(ports), delay))
    summary(*walk(a.host, ports, a.src, delay))


def run_brute(a, cfg):
    port = int(cfg.get("gw.decoy_ftp_port", "2121"))
    print("ftp brute force from %s against :%d, %d guesses" % (a.src, port, a.count))
    try:
        s = open_from(a.host, port, a.src, 3.0)
    except OSError as e:
        sys.exit("cannot reach the ftp decoy: %s" % e)
    print("  banner:", read_some(s, 1.0).decode("ascii", "replace").strip())
    guesses = ["123456", "password", "admin", "letmein", "qwerty", "root", "toor", "12345678", "abc123", "welcome"]
    for i in range(a.count):
        pw = guesses[i % len(guesses)]
        try:
            s.sendall(b"USER admin\r\n")
            read_some(s, 1.0)
            s.sendall(("PASS %s\r\n" % pw).encode())
            reply = read_some(s, 1.0).decode("ascii", "replace").strip()
        except OSError:
            reply = ""
        if not reply:
            print("  guess %d (%s): connection closed by the server" % (i + 1, pw))
            break
        print("  guess %d (%s): %s" % (i + 1, pw, reply.replace("\r\n", " | ")))
    s.close()


def run_benign(a, cfg):
    port = ports_of(cfg, "gw.service_ports", [8080])[0]
    print("benign client %s -> :%d, %d requests" % (a.src, port, a.count))
    counts = {}
    for _ in range(a.count):
        kind, text = probe(a.host, port, a.src)
        counts[kind] = counts.get(kind, 0) + 1
        print("  %s -> :%d %-7s %s" % (a.src, port, kind, text))
        time.sleep(0.2)
    summary(counts, None)
    if counts.get("DECOY"):
        print("PROBLEM: a benign client was redirected")
        sys.exit(1)


def run_burst(a, cfg):
    port = ports_of(cfg, "gw.service_ports", [8080])[0]
    print("burst from %s: %d connections at once to :%d" % (a.src, a.count, port))
    counts = {}
    lock = threading.Lock()

    def one():
        kind, _ = probe(a.host, port, a.src, timeout=5.0)
        with lock:
            counts[kind] = counts.get(kind, 0) + 1

    start = time.time()
    threads = [threading.Thread(target=one) for _ in range(a.count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print("finished in %.2fs" % (time.time() - start))
    summary(counts, None)


def main():
    ap = argparse.ArgumentParser(description="lab-only attacker for the honeypot gateway")
    ap.add_argument("scenario", choices=["scan", "sweep", "slow", "brute", "benign", "burst"])
    ap.add_argument("--host", default="127.0.0.1", help="gateway address (loopback or private only)")
    ap.add_argument("--src", default=None, help="source address to bind to, e.g. 127.0.0.2")
    ap.add_argument("--delay", type=float, default=None, help="seconds between probes")
    ap.add_argument("--count", type=int, default=None, help="guesses / requests / connections")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    a = ap.parse_args()

    default_src = {"scan": "127.0.0.2", "sweep": "127.0.0.3", "slow": "127.0.0.4",
                   "brute": "127.0.0.5", "benign": "127.0.0.9", "burst": "127.0.0.6"}
    a.host = require_private("target", a.host)
    a.src = require_private("source", a.src or default_src[a.scenario])
    if a.count is None:
        a.count = {"brute": 8, "benign": 5, "burst": 60}.get(a.scenario, 1)
    cfg = read_config(a.config)

    if a.scenario == "scan":
        run_scan(a, cfg)
    elif a.scenario == "sweep":
        run_sweep(a, cfg, 0.1)
    elif a.scenario == "slow":
        run_sweep(a, cfg, 2.0)
    elif a.scenario == "brute":
        run_brute(a, cfg)
    elif a.scenario == "benign":
        run_benign(a, cfg)
    elif a.scenario == "burst":
        run_burst(a, cfg)


if __name__ == "__main__":
    main()
