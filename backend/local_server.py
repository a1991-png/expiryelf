#!/usr/bin/env python3
"""Local dev server: serves ../frontend and the JSON API on :8000.

Usage:  python3 backend/local_server.py   (from project root)
Then open http://127.0.0.1:8000
Run one check cycle manually:  python3 -c "import sys; sys.path.insert(0,'backend'); from sitepulse.worker import run_once; print(run_once())"
"""
import json
import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from sitepulse.api import handle  # noqa: E402
from sitepulse.store import LocalStore  # noqa: E402

FRONTEND = os.path.join(os.path.dirname(__file__), "..", "frontend")
STORE = LocalStore(os.path.join(os.path.dirname(__file__), "..", "sitepulse-local.json"))


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=FRONTEND, **kwargs)

    def _api(self, method):
        parts = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        body = {}
        if method == "POST":
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                body = {}
        result = handle(method, parts.path, query, body, store=STORE,
                        client_ip=self.client_address[0])
        payload = result["body"].encode()
        self.send_response(result["statusCode"])
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path.startswith("/api/"):
            self._api("GET")
        else:
            super().do_GET()

    def do_POST(self):
        if self.path.startswith("/api/"):
            self._api("POST")
        else:
            self.send_error(404)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"ExpiryElf local dev server: http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
