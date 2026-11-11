"""Harmless C2 stand-in that runs inside the VM.

It answers GET requests with a short text and logs each request. /time returns the VM
clock so the Windows host can measure the clock offset. It executes nothing it receives.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_log_lock = threading.Lock()
_log_path: Path | None = None


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/time":
            body = json.dumps({"epoch": time.time()}).encode()
        else:
            body = b"no-task"
            self._log_request()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _log_request(self) -> None:
        if _log_path is None:
            return
        record = {
            "epoch": time.time(),
            "client": self.client_address[0],
            "port": self.server.server_address[1],
            "path": self.path,
        }
        with _log_lock, _log_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record) + "\n")

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    global _log_path
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ports", type=int, nargs="+", default=[8080])
    parser.add_argument("--duration", type=float, required=True, help="Seconds until auto-exit")
    parser.add_argument("--log", type=Path, default=None, help="JSONL request log")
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
