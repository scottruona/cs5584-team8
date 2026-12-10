"""Harmless C2 stand-in inside the VM: answers check-ins with a short text and logs them.

Executes nothing it receives (POST bodies are discarded). ?size=N returns N filler bytes
for size experiments; /time returns the VM clock so the host can correct clock offset.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

MAX_REPLY_BYTES = 65536
MAX_BODY_BYTES = 65536

_log_lock = threading.Lock()
_log_path: Path | None = None


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self._reply(received=0)

    def do_POST(self) -> None:
        length = min(int(self.headers.get("Content-Length", 0) or 0), MAX_BODY_BYTES)
        self.rfile.read(length)
        self._reply(received=length)

    def _reply(self, received: int) -> None:
        url = urlsplit(self.path)
        if url.path == "/time":
            body = json.dumps({"epoch": time.time()}).encode()
        else:
            size = parse_qs(url.query).get("size", [None])[0]
            if size is not None and size.isdigit():
                body = b"y" * min(int(size), MAX_REPLY_BYTES)
            else:
                body = b"no-task"
            self._log_request(received, len(body))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _log_request(self, received: int, sent: int) -> None:
        if _log_path is None:
            return
        record = {
            "epoch": time.time(),
            "client": self.client_address[0],
            "port": self.server.server_address[1],
            "path": self.path,
            "method": self.command,
            "body_received": received,
            "body_sent": sent,
        }
        with _log_lock, _log_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record) + "\n")

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    global _log_path
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ports", type=int, nargs="+", default=[8080], help="ports to listen on")
    parser.add_argument("--duration", type=float, required=True,
                        help="seconds until it exits by itself")
    parser.add_argument("--log", type=Path, default=None,
                        help="file to log each request to (JSON lines)")
    args = parser.parse_args()

    if args.log:
        args.log.parent.mkdir(parents=True, exist_ok=True)
        _log_path = args.log
    for port in args.ports:
        server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"listening on {args.ports} for {args.duration:.0f}s", flush=True)
    time.sleep(args.duration)


if __name__ == "__main__":
    main()
