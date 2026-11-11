"""Run nmap port scans inside the VM and record what was done and when.

Each run appends one line to <experiment-dir>/ground_truth.jsonl and saves nmap's XML
report under <experiment-dir>/nmap/. Only the host-only testbed network may be targeted.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

TESTBED_NETWORK = ipaddress.ip_network("192.168.56.0/24")
SCAN_FLAGS = {"syn": "-sS", "connect": "-sT"}


def require_testbed_target(target: str) -> None:
    if ipaddress.ip_address(target) not in TESTBED_NETWORK:
        raise SystemExit(f"Refusing to scan {target}: only {TESTBED_NETWORK} is allowed")


def build_nmap_command(scan: str, target: str, top_ports: int, xml_path: Path) -> list[str]:
    command = [
        "nmap",
        SCAN_FLAGS[scan],
        "-Pn",
        "-n",
        "-T4",
        "--top-ports",
        str(top_ports),
        "-oX",
        str(xml_path),
        target,
    ]
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        command.insert(0, "sudo")
    return command


def summarize_nmap_xml(xml_path: Path) -> dict[str, object]:
    root = ET.parse(xml_path).getroot()
    states: dict[str, int] = {}
    for state in root.iter("state"):
        name = state.get("state", "unknown")
        states[name] = states.get(name, 0) + 1
    for extra in root.iter("extraports"):
        name = extra.get("state", "unknown")
        states[name] = states.get(name, 0) + int(extra.get("count", 0))
    info = root.find("scaninfo")
    return {
        "nmap_version": root.get("version"),
        "ports_requested": int(info.get("numservices", 0)) if info is not None else None,
        "port_states": states,
    }


def run_one(run_id: str, scan: str, args: argparse.Namespace, nmap_dir: Path) -> dict[str, object]:
    xml_path = nmap_dir / f"{run_id}.xml"
    command = build_nmap_command(scan, args.target, args.top_ports, xml_path)
    start = time.time()
    if args.dry_run:
        exit_code, summary = 0, {"dry_run": True}
    else:
        result = subprocess.run(command, stdout=subprocess.DEVNULL, check=False)
        exit_code = result.returncode
        summary = summarize_nmap_xml(xml_path) if exit_code == 0 else {}
    return {
        "run_id": run_id,
        "scenario": f"scan_{scan}",
        "expected_kind": "port_scan",
        "source_ip": args.source_ip,
        "destination_ip": args.target,
        "clock": "vm",
        "start_epoch": start,
        "end_epoch": time.time(),
        "exit_code": exit_code,
        "command": command,
        **summary,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-dir", type=Path, required=True)
    parser.add_argument("--target", default="192.168.56.1")
    parser.add_argument("--source-ip", default="192.168.56.20")
    parser.add_argument(
        "--scans", nargs="+", choices=sorted(SCAN_FLAGS), default=["syn", "connect"]
    )
    parser.add_argument("--repeat", type=int, default=10)
    parser.add_argument("--top-ports", type=int, default=200)
    parser.add_argument(
        "--pause",
        type=float,
        default=70.0,
        help="Seconds between runs. Must exceed the detector's alert cooldown.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Record runs without calling nmap")
    args = parser.parse_args()
    require_testbed_target(args.target)

    nmap_dir = args.experiment_dir / "nmap"
    nmap_dir.mkdir(parents=True, exist_ok=True)
    ground_truth = args.experiment_dir / "ground_truth.jsonl"
    plan = [(scan, i) for scan in args.scans for i in range(1, args.repeat + 1)]

    for index, (scan, i) in enumerate(plan):
        run_id = f"{scan}_{i:02d}"
        record = run_one(run_id, scan, args, nmap_dir)
        with ground_truth.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record) + "\n")
        took = record["end_epoch"] - record["start_epoch"]
        print(
            f"[{index + 1}/{len(plan)}] {run_id} exit={record['exit_code']} took={took:.1f}s",
            flush=True,
        )
        if record["exit_code"] != 0:
            print(f"nmap failed on {run_id}; continuing", file=sys.stderr, flush=True)
        if index < len(plan) - 1:
            time.sleep(args.pause)


if __name__ == "__main__":
    main()
