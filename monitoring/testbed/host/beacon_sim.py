"""Harmless periodic check-in generator that runs on the Windows host.

It sends short HTTP GET requests to the VM and discards the reply, so the PC behaves like
a bot polling a C2 server. It has no command, file, or data-transfer capability.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import time
import urllib.request
from pathlib import Path

TESTBED_NETWORK = ipaddress.ip_network("192.168.56.0/24")
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def run_beacon(
    host: str,
    port: int,
    interval: float,
    count: int,
    run_id: str,
    source_ip: str = "192.168.56.1",
) -> dict[str, object]:
    if ipaddress.ip_address(host) not in TESTBED_NETWORK:
        raise SystemExit(f"Refusing to contact {host}: only {TESTBED_NETWORK} is allowed")
    url = f"http://{host}:{port}/status"
    start = time.time()
    succeeded = 0
    for i in range(count):
        try:
            _OPENER.open(url, timeout=5).read()
            succeeded += 1
        except OSError as error:
            print(f"check-in {i + 1} failed: {error}", flush=True)
        if i < count - 1:
            time.sleep(interval)
    return {
        "run_id": run_id,
        "scenario": f"beacon_{port}",
        "expected_kind": "botnet_beacon",
        "source_ip": source_ip,
        "destination_ip": host,
        "destination_port": port,
        "clock": "host",
        "start_epoch": start,
        "end_epoch": time.time(),
        "exit_code": 0 if succeeded == count else 1,
        "interval_seconds": interval,
        "checkins_sent": count,
        "checkins_succeeded": succeeded,
    }


def append_jsonl(path: Path, record: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-dir", type=Path, required=True)
    parser.add_argument("--host", default="192.168.56.20")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--count", type=int, default=18)
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args()
    run_id = args.run_id or f"beacon_{args.port}_{int(time.time())}"
    record = run_beacon(args.host, args.port, args.interval, args.count, run_id)
    append_jsonl(args.experiment_dir / "ground_truth.jsonl", record)
    print(json.dumps(record))


if __name__ == "__main__":
    main()
