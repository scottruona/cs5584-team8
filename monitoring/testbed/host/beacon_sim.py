"""Harmless bot stand-in: sends periodic HTTP check-ins from the host to the VM.

Behaves like a bot polling its C2 server but carries no commands or data (filler
letters only), and refuses any address outside the testbed network 192.168.56.0/24.
Options set the message sizes and a random delay (jitter) for experiments.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import random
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
    request_bytes: int = 0,
    response_bytes: int | None = None,
    jitter: float = 0.0,
    seed: int | None = None,
    scenario: str | None = None,
) -> dict[str, object]:
    if ipaddress.ip_address(host) not in TESTBED_NETWORK:
        raise SystemExit(f"Refusing to contact {host}: only {TESTBED_NETWORK} is allowed")
    if not 0.0 <= jitter < 1.0:
        raise SystemExit("jitter must be in [0, 1)")
    url = f"http://{host}:{port}/status"
    if response_bytes is not None:
        url += f"?size={response_bytes}"
    body = b"x" * request_bytes if request_bytes > 0 else None
    rng = random.Random(seed)
    start = time.time()
    succeeded = 0
    for i in range(count):
        try:
            _OPENER.open(urllib.request.Request(url, data=body), timeout=5).read()
            succeeded += 1
        except OSError as error:
            print(f"check-in {i + 1} failed: {error}", flush=True)
        if i < count - 1:
            time.sleep(interval * (1 + rng.uniform(-jitter, jitter)))
    return {
        "run_id": run_id,
        "scenario": scenario or f"beacon_{port}",
        "expected_kind": "botnet_beacon",
        "expected_kinds": ["botnet_beacon", "periodic_beacon"],
        "source_ip": source_ip,
        "destination_ip": host,
        "destination_port": port,
        "clock": "host",
        "start_epoch": start,
        "end_epoch": time.time(),
        "exit_code": 0 if succeeded == count else 1,
        "interval_seconds": interval,
        "jitter": jitter,
        "request_bytes": request_bytes,
        "response_bytes": response_bytes,
        "checkins_sent": count,
        "checkins_succeeded": succeeded,
    }


def append_jsonl(path: Path, record: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-dir", type=Path, required=True,
                        help="folder where ground_truth.jsonl is appended")
    parser.add_argument("--host", default="192.168.56.20", help="VM address (testbed network only)")
    parser.add_argument("--port", type=int, default=8080, help="VM port of the C2 stand-in")
    parser.add_argument("--interval", type=float, default=10.0, help="seconds between check-ins")
    parser.add_argument("--count", type=int, default=18, help="number of check-ins")
    parser.add_argument("--run-id", default=None, help="name of this run in the ground truth")
    parser.add_argument("--request-bytes", type=int, default=0,
                        help="filler bytes sent as a POST body (0 = plain GET)")
    parser.add_argument("--response-bytes", type=int, default=None,
                        help="filler bytes the VM replies with (default: short text)")
    parser.add_argument("--jitter", type=float, default=0.0,
                        help="random delay as a fraction of the interval, e.g. 0.3 = +/-30%%")
    args = parser.parse_args()
    run_id = args.run_id or f"beacon_{args.port}_{int(time.time())}"
    record = run_beacon(
        args.host,
        args.port,
        args.interval,
        args.count,
        run_id,
        request_bytes=args.request_bytes,
        response_bytes=args.response_bytes,
        jitter=args.jitter,
    )
    append_jsonl(args.experiment_dir / "ground_truth.jsonl", record)
    print(json.dumps(record))


if __name__ == "__main__":
    main()
