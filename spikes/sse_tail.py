#!/usr/bin/env python3
"""Spike 4: serve a JSONL log to a browser page live (the dashboard's transport).

    python spikes/sse_tail.py --log events.jsonl --port 8088
    open http://localhost:8088   (not 8000: that is a trap port)

Standard library only. Each new line appended to the log is pushed to the page
as a server-sent event. Split C builds the real dashboard on this same idea.
"""
import argparse
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"""<!doctype html><meta charset=utf-8><title>honeypot feed</title>
<body style="font:14px monospace;margin:16px"><h3>live log</h3><pre id=o></pre>
<script>
const o = document.getElementById('o');
new EventSource('/events').onmessage = e => { o.textContent = e.data + '\\n' + o.textContent; };
</script>"""


def make_handler(log_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(PAGE)))
                self.end_headers()
                self.wfile.write(PAGE)
            elif self.path == "/events":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                try:
                    while not os.path.exists(log_path):
                        time.sleep(0.2)
                    with open(log_path, "r", encoding="utf-8") as f:
                        while True:
                            line = f.readline()
                            if line:
                                self.wfile.write(b"data: " + line.rstrip("\n").encode("utf-8") + b"\n\n")
                                self.wfile.flush()
                            else:
                                time.sleep(0.2)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass
            else:
                self.send_error(404)

        def log_message(self, *args):  # keep the console quiet
            pass

    return Handler


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True, help="JSONL file to tail")
    ap.add_argument("--port", type=int, default=8088)  # 8000 and 8001 are trap ports
    args = ap.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.log))
    print(f"serving http://localhost:{args.port}  (tailing {args.log})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
