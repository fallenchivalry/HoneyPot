#!/usr/bin/env python3
"""ctest console_smoke: start the presenter console on a free port against a temporary data
folder, replay the mvp trace through its API, and check the result and the safety refusals.

    python3 app/console/smoke_check.py <folder with hp_app>
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def call(base, path, body=None, header=True):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method="GET" if body is None else "POST")
    if body is not None:
        req.add_header("Content-Type", "application/json")
        if header:
            req.add_header("X-Console", "1")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if r.headers.get("Content-Type", "").startswith("application/json") else raw)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def stream_lines(base, log):
    """Reads the first SSE batch: a JSON array with each log line as its own string, so the page
    can count one malformed line as a parse error without losing the rest of the batch."""
    req = urllib.request.Request(base + "/api/stream?log=" + urllib.parse.quote(log))
    with urllib.request.urlopen(req, timeout=10) as r:
        event = None
        for raw in r:
            line = raw.decode("utf-8").rstrip("\n")
            if line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("data:") and event == "batch":
                batch = json.loads(line[5:])
                return isinstance(batch, list) and batch and all(isinstance(x, str) and json.loads(x)["type"] for x in batch)
    return False


def check(cond, what):
    if not cond:
        raise AssertionError(what)
    print("ok   " + what)


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: smoke_check.py <folder with hp_app>")
    port = free_port()
    base = "http://127.0.0.1:%d" % port
    with tempfile.TemporaryDirectory() as data:
        srv = subprocess.Popen([sys.executable, os.path.join(HERE, "server.py"), "--port", str(port), "--bin", sys.argv[1],
                                "--data", data], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            for _ in range(50):
                try:
                    call(base, "/api/info")
                    break
                except OSError:
                    time.sleep(0.1)
            status, page = call(base, "/")
            check(status == 200 and b"Honeypot console" in page, "serves the page")
            status, info = call(base, "/api/info")
            check(status == 200 and all(info["tools"].values()), "finds hp_app, hp_tracegen, hp_replay_eval, hp_pcap_stats")
            check(any(r.get("section") for r in info["config"]), "reads the config file with its sections")
            check(call(base, "/api/replay", {"trace": "mvp"}, header=False)[0] == 403, "refuses a POST without X-Console")
            check(call(base, "/api/stream?log=../secrets.jsonl")[0] == 400, "refuses a log path outside data/")
            check(call(base, "/api/attack", {"scenario": "scan", "src": "8.8.8.8"})[0] == 400, "refuses a non-loopback source")
            check(call(base, "/api/attack", {"scenario": "scan"})[0] == 409, "refuses an attack while the gateway is stopped")
            check(call(base, "/api/replay", {"trace": "../x"})[0] == 400, "refuses a bad trace name")
            status, _ = call(base, "/api/replay", {"trace": "mvp"})
            check(status == 200, "starts a replay of the mvp trace")
            result = None
            for _ in range(300):
                status, result = call(base, "/api/replay/result?trace=mvp")
                if status == 200:
                    break
                time.sleep(0.1)
            check(status == 200 and result["ok"], "the replay finishes")
            tally = result["evaluation"]["modes"]["immediate"]["tally"]
            check(tally["fn"] == 0 and tally["fp"] == 0 and tally["tp"] >= 2, "every mvp attack caught, nothing benign flagged")
            check(result["pcap_stats"]["malformed"] == 0, "pcap_stats sees no malformed frames")
            log = os.path.join(data, result["logs"]["resolved"])
            with open(log, encoding="utf-8") as f:
                types = {json.loads(line)["type"] for line in f}
            check({"config", "explain", "event", "decision", "ds", "stat"} <= types, "the log carries explain records")
            check(all(call(base, "/static/" + f)[0] == 200 for f in ("console.js", "console.css")), "serves the script and stylesheet")
            check(stream_lines(base, result["logs"]["resolved"]), "streams the log as one string per record")
        finally:
            srv.terminate()
            srv.wait(timeout=10)
    print("console smoke test passed")


if __name__ == "__main__":
    main()
