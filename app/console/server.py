#!/usr/bin/env python3
"""Presenter console for the honeypot. Standard library only.

    python3 app/console/server.py                 then open http://127.0.0.1:8090
    python3 app/console/server.py --bin build/bin/Release      (Windows / Visual Studio builds)

One page that drives the whole system during a presentation, so nothing has to be typed into
terminals while people watch:

  * starts and stops the gateway (hp_app --gateway --explain) and launches attack_sim scenarios
  * replays traces (hp_tracegen, hp_app --replay --explain, hp_replay_eval, hp_pcap_stats)
  * runs the test suite (ctest)
  * streams every JSONL log and every command's output to the page (server-sent events)

Safety: it listens on 127.0.0.1 only, runs a fixed set of the project's own programs with
validated arguments (never a shell), and attack sources must be 127.x.x.x addresses.
"""
import argparse
import atexit
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
DATA = os.path.join(ROOT, "data")
CONSOLE_DATA = os.path.join(DATA, "console")
TRACES = os.path.join(DATA, "traces")
GATEWAY_LOG = "console/gateway.jsonl"  # relative to data/

SCENARIOS = {  # attack_sim scenario -> default source address
    "scan": "127.0.0.2", "sweep": "127.0.0.3", "slow": "127.0.0.4",
    "brute": "127.0.0.5", "burst": "127.0.0.6", "benign": "127.0.0.9",
}
BUILTIN_TRACES = {"mvp": "mvp", "compare": "compare"}  # name -> hp_tracegen --scenario
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
LOG_RE = re.compile(r"^[A-Za-z0-9_./-]{1,160}\.jsonl$")
LOOPBACK_RE = re.compile(r"^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}


def pretty(cmd):
    """A command line as people would type it: repo-relative paths, program names without folders."""
    out = []
    for i, c in enumerate(cmd):
        if i == 0 or c == sys.executable:
            out.append(os.path.basename(c))
        elif os.path.isabs(c) and c.startswith(ROOT + os.sep):
            out.append(os.path.relpath(c, ROOT).replace(os.sep, "/"))
        else:
            out.append(c)
    return " ".join(out)


def exe(name):
    return name + (".exe" if os.name == "nt" else "")


def find_bin_dir(explicit):
    """Where the build put hp_app: build/bin (Ninja, Make) or build/bin/<Config> (Visual Studio)."""
    candidates = [explicit] if explicit else []
    for build in ("build", "build-clang", "build-san"):
        for sub in ("bin", os.path.join("bin", "Release"), os.path.join("bin", "RelWithDebInfo"),
                    os.path.join("bin", "Debug")):
            candidates.append(os.path.join(ROOT, build, sub))
    for c in candidates:
        if c and os.path.isfile(os.path.join(c, exe("hp_app"))):
            return os.path.abspath(c)
    return os.path.abspath(explicit) if explicit else None


def build_dir_of(bin_dir):
    """The CMake build directory that contains bin_dir (where ctest runs)."""
    d = bin_dir
    for _ in range(3):
        if d and os.path.isfile(os.path.join(d, "CTestTestfile.cmake")):
            return d
        d = os.path.dirname(d) if d else d
    return None


def data_path(rel):
    """A log path under data/, validated: no absolute paths, no '..'."""
    if not LOG_RE.match(rel) or ".." in rel.split("/"):
        return None
    full = os.path.abspath(os.path.join(DATA, rel))
    return full if full.startswith(os.path.abspath(DATA) + os.sep) else None


def read_config_file(path):
    """config/honeypot.cfg as rows, in file order, for the System view: {"section": title} for a
    '# --- Split A (engine) ---' heading, else {"key", "value", "comment"}. An indented comment-only
    line continues the comment of the key above it."""
    rows = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                body, _, comment = line.partition("#")
                if "=" in body:
                    k, v = body.split("=", 1)
                    rows.append({"key": k.strip(), "value": v.strip(), "comment": comment.strip()})
                elif not body.strip() and comment.strip().startswith("---"):
                    rows.append({"section": comment.strip().strip("-").strip()})
                elif rows and "key" in rows[-1] and comment and line[:1].isspace():
                    rows[-1]["comment"] = (rows[-1]["comment"] + " " + comment.strip()).strip()
    except OSError:
        pass
    return rows


# ---- jobs: the programs this console runs, with their output kept for the page -------------------

class Jobs:
    def __init__(self):
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.lines = collections.deque(maxlen=4000)  # (seq, job, text)
        self.seq = 0
        self.procs = {}       # job name -> Popen (running or finished)
        self.status = {}      # job name -> {"state", "rc", "started", "ended", "cmd"}
        self.results = {}     # replay trace -> result dict

    def say(self, job, text):
        with self.cond:
            self.seq += 1
            self.lines.append((self.seq, job, text))
            self.cond.notify_all()

    def running(self, job):
        with self.lock:
            p = self.procs.get(job)
            return p is not None and p.poll() is None

    def start(self, job, cmd, cwd=ROOT, on_exit=None):
        """Start cmd (a list, never a shell string) and pump its output into the shared buffer."""
        self.say(job, "$ " + pretty(cmd))
        try:
            p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", bufsize=1)
        except OSError as e:
            self.say(job, "could not start: %s" % e)
            with self.lock:
                self.status[job] = {"state": "failed", "rc": None, "cmd": cmd[0], "started": time.time(),
                                    "ended": time.time()}
            return None
        with self.lock:
            self.procs[job] = p
            self.status[job] = {"state": "running", "rc": None, "cmd": os.path.basename(cmd[0]),
                                "started": time.time(), "ended": None}

        def pump():
            for line in p.stdout:
                self.say(job, line.rstrip("\n"))
            rc = p.wait()
            with self.lock:
                self.status[job].update(state="done" if rc == 0 else "failed", rc=rc, ended=time.time())
            self.say(job, "[exit %d]" % rc)
            if on_exit:
                on_exit(rc)

        threading.Thread(target=pump, daemon=True).start()
        return p

    def run(self, job, cmd, timeout=600):
        """Run to completion (used inside worker threads). Returns (rc, captured stdout)."""
        self.say(job, "$ " + pretty(cmd))
        try:
            p = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                               text=True, encoding="utf-8", errors="replace", timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            self.say(job, "failed: %s" % e)
            return -1, ""
        for line in p.stderr.splitlines():
            self.say(job, line)
        return p.returncode, p.stdout

    def stop(self, job):
        with self.lock:
            p = self.procs.get(job)
        if p is None or p.poll() is not None:
            return False
        p.terminate()  # SIGTERM: hp_app stops its loop and writes the final stat record
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
        return True

    def stop_all(self):
        for job in list(self.procs):
            self.stop(job)


JOBS = Jobs()


# ---- the actions behind the buttons --------------------------------------------------------------

class Console:
    def __init__(self, bin_dir):
        self.bin_dir = bin_dir
        self.build_dir = build_dir_of(bin_dir) if bin_dir else None

    def tool(self, name):
        return os.path.join(self.bin_dir or "", exe(name))

    def have(self, name):
        return bool(self.bin_dir) and os.path.isfile(self.tool(name))

    def info(self):
        version = ""
        if self.have("hp_app"):
            try:
                version = subprocess.run([self.tool("hp_app"), "--version"], cwd=ROOT, capture_output=True, text=True,
                                         timeout=10).stdout
            except (OSError, subprocess.TimeoutExpired) as e:
                version = "hp_app --version failed: %s" % e
        traces = []
        if os.path.isdir(TRACES):
            for f in sorted(os.listdir(TRACES)):
                if f.endswith(".pcap"):
                    stem = f[:-5]
                    traces.append({"name": stem, "truth": os.path.isfile(os.path.join(TRACES, stem + "_truth.csv")),
                                   "bytes": os.path.getsize(os.path.join(TRACES, f))})
        for b in BUILTIN_TRACES:
            if not any(t["name"] == b for t in traces):
                traces.append({"name": b, "truth": True, "bytes": 0, "generated_on_demand": True})
        logs = []
        for base, _, files in os.walk(DATA):
            for f in files:
                if f.endswith(".jsonl"):
                    full = os.path.join(base, f)
                    logs.append({"log": os.path.relpath(full, DATA).replace(os.sep, "/"),
                                 "bytes": os.path.getsize(full), "mtime": os.path.getmtime(full)})
        logs.sort(key=lambda x: -x["mtime"])
        with JOBS.lock:
            status = {k: dict(v) for k, v in JOBS.status.items()}
        return {
            "root": ROOT, "bin_dir": self.bin_dir, "build_dir": self.build_dir,
            "tools": {t: self.have(t) for t in ("hp_app", "hp_tracegen", "hp_replay_eval", "hp_pcap_stats")},
            "ctest": shutil.which("ctest") is not None,
            "version": version, "config": read_config_file(os.path.join(ROOT, "config", "honeypot.cfg")),
            "traces": traces, "logs": logs[:40], "jobs": status, "gateway_log": GATEWAY_LOG,
            "scenarios": SCENARIOS, "results": sorted(JOBS.results),
        }

    # -- gateway --
    def start_gateway(self, explain=True):
        if JOBS.running("gateway"):
            return 409, {"error": "the gateway is already running"}
        if not self.have("hp_app"):
            return 400, {"error": "hp_app not found: build first (scripts/check.sh), or pass --bin"}
        os.makedirs(CONSOLE_DATA, exist_ok=True)
        log = data_path(GATEWAY_LOG)
        open(log, "w").close()  # a fresh session: the page rebuilds its picture from an empty log
        cmd = [self.tool("hp_app"), "--gateway", "--log", log, "--config", os.path.join(ROOT, "config", "honeypot.cfg")]
        if explain:
            cmd.append("--explain")
        JOBS.start("gateway", cmd)
        return 200, {"log": GATEWAY_LOG}

    def stop_gateway(self):
        return 200, {"stopped": JOBS.stop("gateway")}

    # -- attacks --
    def attack(self, scenario, src, count=None, delay=None):
        if scenario not in SCENARIOS:
            return 400, {"error": "unknown scenario %r" % scenario}
        src = (src or SCENARIOS[scenario]).strip()
        m = LOOPBACK_RE.match(src)
        if not m or not all(0 <= int(x) <= 255 for x in m.groups()) or src == "127.0.0.1":
            return 400, {"error": "the source must be a 127.x.x.x address other than 127.0.0.1"}
        if not JOBS.running("gateway"):
            return 409, {"error": "start the gateway first"}
        job = "attack-" + scenario  # one per scenario: a benign client can run while an attack does
        if JOBS.running(job):
            return 409, {"error": "the %s scenario is still running; wait for it or stop it" % scenario}
        cmd = [sys.executable, os.path.join(ROOT, "split_c_gateway", "attack_sim", "attack_sim.py"), scenario,
               "--src", src, "--config", os.path.join(ROOT, "config", "honeypot.cfg")]
        if count is not None:
            cmd += ["--count", str(max(1, min(int(count), 200)))]
        if delay is not None:
            cmd += ["--delay", "%.3f" % max(0.0, min(float(delay), 5.0))]
        JOBS.start(job, cmd)
        return 200, {"scenario": scenario, "src": src}

    def stop_attack(self):
        stopped = [j for j in list(JOBS.procs) if j.startswith("attack-") and JOBS.stop(j)]
        return 200, {"stopped": len(stopped)}

    # -- replay and evaluation --
    def replay(self, trace):
        if not NAME_RE.match(trace or ""):
            return 400, {"error": "bad trace name"}
        if JOBS.running("replay"):
            return 409, {"error": "a replay is already running"}
        for t in ("hp_app", "hp_tracegen", "hp_replay_eval", "hp_pcap_stats"):
            if not self.have(t):
                return 400, {"error": "%s not found: build first" % t}
        pcap = os.path.join(TRACES, trace + ".pcap")
        if not os.path.isfile(pcap) and trace not in BUILTIN_TRACES:
            return 404, {"error": "no data/traces/%s.pcap" % trace}
        with JOBS.lock:
            JOBS.status["replay"] = {"state": "running", "rc": None, "cmd": "replay " + trace, "started": time.time(),
                                     "ended": None}
            JOBS.procs.pop("replay", None)
        threading.Thread(target=self._replay_worker, args=(trace,), daemon=True).start()
        return 200, {"trace": trace}

    def _replay_worker(self, trace):
        job = "replay"
        ok = True
        os.makedirs(TRACES, exist_ok=True)
        os.makedirs(os.path.join(CONSOLE_DATA, "replay"), exist_ok=True)
        pcap = os.path.join(TRACES, trace + ".pcap")
        truth = os.path.join(TRACES, trace + "_truth.csv")
        generated = trace in BUILTIN_TRACES
        if generated and not os.path.isfile(pcap):
            rc, out = JOBS.run(job, [self.tool("hp_tracegen"), pcap, truth, "--seed", "1", "--scenario",
                                     BUILTIN_TRACES[trace]])
            for line in out.splitlines():
                JOBS.say(job, line)
            ok = rc == 0
        result = {"trace": trace, "generated": generated, "has_truth": os.path.isfile(truth), "logs": {},
                  "finished": None}
        cfg = os.path.join(ROOT, "config", "honeypot.cfg")
        # Generated traces have correct checksums, so check them; real captures show offloading.
        verify = ["--set", "wire.verify_checksums=1"] if generated else []
        for mode in ("immediate", "resolved"):
            if not ok:
                break
            rel = "console/replay/%s.%s.jsonl" % (trace, mode)
            rc, _ = JOBS.run(job, [self.tool("hp_app"), "--replay", pcap, "--config", cfg, "--explain",
                                   "--set", "wire.syn_hint_mode=" + mode, "--log", data_path(rel)] + verify)
            result["logs"][mode] = rel
            ok = ok and rc == 0
        if ok:
            rc, out = JOBS.run(job, [self.tool("hp_pcap_stats"), pcap, "--json"])
            try:
                result["pcap_stats"] = json.loads(out)
            except ValueError:
                JOBS.say(job, "hp_pcap_stats gave no JSON")
        if ok and result["has_truth"]:
            args = [self.tool("hp_replay_eval"), pcap, truth, "--config", cfg, "--compare", "--json"]
            if generated:
                args.append("--verify")
            rc, out = JOBS.run(job, args)
            try:
                result["evaluation"] = json.loads(out)
            except ValueError:
                JOBS.say(job, "hp_replay_eval gave no JSON")
        result["finished"] = time.time()
        result["ok"] = ok
        with JOBS.lock:
            JOBS.results[trace] = result
            JOBS.status[job].update(state="done" if ok else "failed", rc=0 if ok else 1, ended=time.time())
        try:
            with open(os.path.join(CONSOLE_DATA, "replay", trace + ".result.json"), "w", encoding="utf-8") as f:
                json.dump(result, f)
        except OSError:
            pass
        JOBS.say(job, "[replay of %s %s]" % (trace, "finished" if ok else "FAILED"))

    def replay_result(self, trace):
        if not NAME_RE.match(trace or ""):
            return 400, {"error": "bad trace name"}
        with JOBS.lock:
            r = JOBS.results.get(trace)
        if r is None:  # from an earlier console session
            try:
                with open(os.path.join(CONSOLE_DATA, "replay", trace + ".result.json"), encoding="utf-8") as f:
                    r = json.load(f)
            except (OSError, ValueError):
                return 404, {"error": "no result for %s yet: run the replay" % trace}
        return 200, r

    # -- tests --
    def check(self, include_e2e):
        if JOBS.running("check"):
            return 409, {"error": "the tests are already running"}
        if not self.build_dir or not shutil.which("ctest"):
            return 400, {"error": "no CMake build directory or no ctest on PATH"}
        cmd = ["ctest", "--output-on-failure", "-C", "Release"]
        if not include_e2e:
            cmd += ["-E", "gateway_e2e|console_smoke"]  # both open loopback ports of their own
        JOBS.start("check", cmd, cwd=self.build_dir)
        return 200, {"started": True}


# ---- HTTP ---------------------------------------------------------------------------------------

def make_handler(console):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def send_json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlparse(self.path)
            q = parse_qs(url.query)
            if url.path in ("/", "/index.html"):
                return self.send_static("index.html")
            if url.path.startswith("/static/"):
                return self.send_static(url.path[len("/static/"):])
            if url.path == "/api/info":
                return self.send_json(200, console.info())
            if url.path == "/api/replay/result":
                return self.send_json(*console.replay_result(q.get("trace", [""])[0]))
            if url.path == "/api/stream":
                path = data_path(q.get("log", [""])[0])
                if not path:
                    return self.send_json(400, {"error": "bad log name"})
                return self.sse(lambda: self.tail(path))
            if url.path == "/api/output":
                return self.sse(self.output)
            self.send_json(404, {"error": "not found"})

        def do_POST(self):
            url = urlparse(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}") if n <= 65536 else {}
            except ValueError:
                return self.send_json(400, {"error": "body is not JSON"})
            if not isinstance(body, dict):
                return self.send_json(400, {"error": "body must be a JSON object"})
            # Refuse requests from other web pages (a page elsewhere cannot set this header without CORS).
            if self.headers.get("X-Console") != "1":
                return self.send_json(403, {"error": "missing X-Console header"})
            try:
                if url.path == "/api/gateway/start":
                    return self.send_json(*console.start_gateway(bool(body.get("explain", True))))
                if url.path == "/api/gateway/stop":
                    return self.send_json(*console.stop_gateway())
                if url.path == "/api/attack":
                    return self.send_json(*console.attack(body.get("scenario"), body.get("src"), body.get("count"),
                                                          body.get("delay")))
                if url.path == "/api/attack/stop":
                    return self.send_json(*console.stop_attack())
                if url.path == "/api/replay":
                    return self.send_json(*console.replay(body.get("trace")))
                if url.path == "/api/check":
                    return self.send_json(*console.check(bool(body.get("e2e", False))))
            except (TypeError, ValueError) as e:
                return self.send_json(400, {"error": str(e)})
            self.send_json(404, {"error": "not found"})

        def send_static(self, name):
            path = os.path.abspath(os.path.join(STATIC, name))
            ext = os.path.splitext(path)[1]
            if not path.startswith(STATIC + os.sep) or ext not in STATIC_TYPES or not os.path.isfile(path):
                return self.send_json(404, {"error": "not found"})
            with open(path, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", STATIC_TYPES[ext])
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)

        def sse(self, producer):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            try:
                producer()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass  # the page went away

        def emit(self, data, event=None):
            msg = ("event: %s\n" % event if event else "") + "data: %s\n\n" % data
            self.wfile.write(msg.encode("utf-8"))
            self.wfile.flush()

        def tail(self, path):
            """Whole log from the start, then follow it. A truncated file (new session) sends 'reset'."""
            while not os.path.exists(path):
                self.wfile.write(b": waiting for the log\n\n")
                self.wfile.flush()
                time.sleep(1)
            idle = 0.0
            f = open(path, "r", encoding="utf-8", errors="replace")  # attacker bytes must never kill the stream
            try:
                batch = []
                while True:
                    pos = f.tell()
                    line = f.readline()
                    if line and not line.endswith("\n"):
                        f.seek(pos)  # the writer is halfway through this line
                        line = ""
                    if line:
                        batch.append(line.rstrip("\n"))
                        if len(batch) < 500:
                            continue
                    if batch:  # many records per message; each line stays a string so the page can
                        # count a malformed line as one parse error instead of losing the batch
                        self.emit(json.dumps(batch), "batch")
                        batch = []
                        idle = 0.0
                        continue
                    try:
                        if os.path.getsize(path) < f.tell():
                            f.close()
                            f = open(path, "r", encoding="utf-8", errors="replace")
                            self.emit("{}", "reset")
                            continue
                    except OSError:
                        pass
                    time.sleep(0.2)
                    idle += 0.2
                    if idle >= 10:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                        idle = 0.0
            finally:
                f.close()

        def output(self):
            """Every job's output lines, oldest kept first, then live."""
            with JOBS.lock:
                backlog = list(JOBS.lines)
            last = 0
            for seq, job, text in backlog:
                self.emit(json.dumps({"seq": seq, "job": job, "text": text}))
                last = seq
            while True:
                with JOBS.cond:
                    JOBS.cond.wait(timeout=10)
                    fresh = [x for x in JOBS.lines if x[0] > last]
                if not fresh:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                for seq, job, text in fresh:
                    self.emit(json.dumps({"seq": seq, "job": job, "text": text}))
                    last = seq

        def log_message(self, *args):
            pass

    return Handler


def main():
    ap = argparse.ArgumentParser(description="presenter console for the honeypot")
    ap.add_argument("--port", type=int, default=8090, help="8000/8001 are trap ports and 8088 is the dashboard")
    ap.add_argument("--bin", default=None, help="folder with hp_app etc. (default: found under build/)")
    ap.add_argument("--data", default=None, help="data folder for traces and logs (default: data/ in the repo)")
    args = ap.parse_args()
    if args.data:  # tests point this at a temporary folder so they never write into the repo
        global DATA, CONSOLE_DATA, TRACES
        DATA = os.path.abspath(args.data)
        CONSOLE_DATA = os.path.join(DATA, "console")
        TRACES = os.path.join(DATA, "traces")

    bin_dir = find_bin_dir(args.bin)
    console = Console(bin_dir)
    atexit.register(JOBS.stop_all)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(console))
    server.daemon_threads = True
    print("presenter console on http://127.0.0.1:%d" % args.port)
    print("  programs: %s" % (bin_dir or "NOT FOUND - build first (scripts/check.sh) or pass --bin"))
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        JOBS.stop_all()


if __name__ == "__main__":
    main()
