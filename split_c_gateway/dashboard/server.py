#!/usr/bin/env python3
"""Dashboard server. Standard library only.

    python3 split_c_gateway/dashboard/server.py --log data/gateway.jsonl
    then open http://127.0.0.1:8088

It serves index.html and streams the JSON-lines log to the page as server-sent events
(the same idea as spikes/sse_tail.py). Every new browser connection gets the whole log from
the start, so reloading the page rebuilds the same picture; the page does all the counting.
"""
import argparse
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def make_handler(log_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path in ("/", "/index.html"):
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    page = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
            elif self.path == "/events":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                try:
                    self.stream_log()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass  # the browser went away
            else:
                self.send_error(404)

        def stream_log(self):
            while not os.path.exists(log_path):  # the gateway may not have started yet
                self.wfile.write(b": waiting for the log file\n\n")
                self.wfile.flush()
                time.sleep(1)
            idle = 0.0
            # errors="replace": a log line must never kill the stream, whatever bytes an attacker sent
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                while True:
                    pos = f.tell()
                    line = f.readline()
                    if line and not line.endswith("\n"):
                        f.seek(pos)  # the gateway is halfway through writing this line
                        line = ""
                    if line:
                        self.wfile.write(b"data: " + line.rstrip("\n").encode("utf-8") + b"\n\n")
                        self.wfile.flush()
                        idle = 0.0
                    else:
                        time.sleep(0.2)
                        idle += 0.2
                        if idle >= 15:  # keep-alive so nothing in between closes the connection
                            self.wfile.write(b": ping\n\n")
                            self.wfile.flush()
                            idle = 0.0

        def log_message(self, *args):  # no console noise
            pass

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True, help="JSONL file written by hp_app --gateway")
    ap.add_argument("--port", type=int, default=8088, help="8000 and 8001 are trap ports, so not those")
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(args.log))
    print("dashboard on http://%s:%d  (log: %s)" % (args.host, args.port, args.log))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
