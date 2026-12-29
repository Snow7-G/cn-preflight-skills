from __future__ import annotations

import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "evals" / "fixtures"
SCRIPTS = {p.stem: p for p in (ROOT / "skills").glob("*/scripts/*.py")}
for path in sorted({p.parent for p in SCRIPTS.values()} | {ROOT / "evals"}):
    sys.path.insert(0, str(path))


def cli(name, *args, code=0, raw=False):
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
    result = subprocess.run([sys.executable, "-B", str(SCRIPTS[name]), *map(str, args)],
                            cwd=ROOT, text=True, capture_output=True, timeout=12, env=env)
    if result.returncode != code or "Traceback" in result.stderr:
        raise AssertionError(f"{name}: exit {result.returncode}, expected {code}. Output withheld.")
    return result if raw else json.loads(result.stdout)


class Sandbox(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        return path


class Loopback(ThreadingHTTPServer):
    # Avoid getfqdn() in HTTPServer.server_bind, including reverse DNS on CI hosts.
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


@contextmanager
def mirror_server():
    requests = []
    stop = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            requests.append((self.command, self.path))
            if self.path == "/slow":
                stop.wait(2)
                return
            status = {"/ok": 200, "/fallback": 405, "/bad": 503, "/redirect": 302}.get(self.path, 404)
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/trap")
            self.end_headers()

        def do_GET(self):
            requests.append((self.command, self.path))
            self.send_response(200 if self.path == "/fallback" else 404)
            self.end_headers()
            self.wfile.write(b"x")

        def log_message(self, *args):
            pass

    with Loopback(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", requests
        finally:
            stop.set()
            server.shutdown()
            worker.join()
