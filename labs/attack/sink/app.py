#!/usr/bin/env python3
"""Generated sink for the attack lab (labs/attack/README.md).

One route per attack class of the 8-class model. The driver replays a
pinned payload list against the matching route (ffuf), so every class is
covered with ground-truth-labelled traffic even where an interactive tool
is thin. This is NOT a real vulnerability: each route reads its input far
enough that the request carries the attack, then answers a short 200. It
executes nothing, opens no file, connects nowhere, and keeps no state. The
only point of the lab is to record the *requests*; the responses are
discarded.

Routes and the class the driver labels their traffic with:

    /sqli      sqli          query parameters id, q
    /xss       xss           query parameters q, name; or a form body
    /cmd       cmdi          query parameters host, cmd
    /path      traversal     query parameters file, page
    /tpl       ssti          query parameter name
    /xml       xxe           POST body (Content-Type: application/xml)
    /dir       other_attack  query parameters user, filter (LDAP / NoSQL)
    /fetch     other_attack  query parameter url (SSRF-shaped)

Any other path answers 200 with "sink". The server binds to the address in
SINK_ADDR (default 0.0.0.0) and SINK_PORT (default 8080).
"""

import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROUTES = {"/sqli", "/xss", "/cmd", "/path", "/tpl", "/xml", "/dir", "/fetch"}
MAX_BODY = 1 << 20  # 1 MiB: read enough to record, never unbounded.


class Handler(BaseHTTPRequestHandler):
    server_version = "sink/1"
    protocol_version = "HTTP/1.1"

    def _route(self):
        return self.path.split("?", 1)[0].rstrip("/") or "/"

    def _reply(self, note):
        body = f"sink: {html.escape(note)}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _drain(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 0:
            self.rfile.read(min(n, MAX_BODY))

    def do_GET(self):
        route = self._route()
        self._reply(route[1:] if route in ROUTES else "ok")

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self._drain()
        route = self._route()
        self._reply(route[1:] if route in ROUTES else "ok")

    def do_PUT(self):
        self.do_POST()

    def log_message(self, *args):  # the capture build records; the sink stays quiet
        pass


def main():
    addr = os.environ.get("SINK_ADDR", "0.0.0.0")
    port = int(os.environ.get("SINK_PORT", "8080"))
    ThreadingHTTPServer((addr, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
