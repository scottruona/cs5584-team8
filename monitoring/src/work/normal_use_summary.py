"""Summarize a normal-use run (testbed/host/run_experiment.py normal) for sharing.

Reads metadata.json, engine_events.jsonl and resources.jsonl of one run and writes,
into the same folder:
- normal_use_summary.json: duration, packets, flows, capture status, CPU, memory,
  alerts per hour and per detector, and a 10-minute timeline.
- alerts_anonymized.jsonl: the alerts with every IP replaced. Addresses of this PC
  (private, link-local and carrier-grade NAT ranges) become "internal-host[-N]",
  public addresses become "external-N" in order of first appearance. Ports, timing
  and the detector's evidence numbers are kept.
Both files hold no addresses or local paths and can be committed; the raw run
folder cannot.

CPU is the engine process's share of the whole machine; "cores" divides that by
one logical CPU (100 / logical CPUs), so 1.0 means one core fully busy.
packets_dropped counts only packets the engine's own queue rejected; packets lost
inside Npcap before the engine sees them are not counted.

Run from monitoring/src:
    python -m work.normal_use_summary ../testbed/runs/<id>_normal
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import statistics
from collections import Counter, defaultdict
from itertools import pairwise
from pathlib import Path
from typing import Any

CGNAT = ipaddress.ip_network("100.64.0.0/10")
BUCKET_SECONDS = 600


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


class Anonymizer:
    def __init__(self) -> None:
        self._names: dict[str, str] = {}
        self._counts: Counter[str] = Counter()

    def __call__(self, address: str | None) -> str | None:
        if not address:
            return address
        if address not in self._names:
            ip = ipaddress.ip_address(address)
            local = ip.is_private or ip.is_link_local or ip in CGNAT
            prefix = "internal-host" if local else "external"
            self._counts[prefix] += 1
            n = self._counts[prefix]
            self._names[address] = prefix if local and n == 1 else f"{prefix}-{n}"
        return self._names[address]


def summarize(run: Path, logical_cpus: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    metadata = json.loads((run / "metadata.json").read_text("utf-8"))
    events = read_jsonl(run / "engine_events.jsonl")
    resources = read_jsonl(run / "resources.jsonl")
    beats = [e for e in events if e["type"] == "monitoring.heartbeat"]
    alerts = [e for e in events if e["type"] == "threat.detected"]
    start, end = events[0]["epoch"], events[-1]["epoch"]
    hours = (end - start) / 3600
    packets = [b["payload"]["packets_seen"] for b in beats]
    cpu = [r["cpu_percent_of_machine"] for r in resources]
    rss = [r["rss_mb"] for r in resources]
    gaps = [b["epoch"] - a["epoch"] for a, b in pairwise(beats)]
    core = 100 / logical_cpus

    anonymize = Anonymizer()
    anonymized = []
    for alert in alerts:
        payload = alert["payload"]
        anonymized.append({
            "minutes_from_start": round((alert["epoch"] - start) / 60, 2),
            "kind": payload["kind"],
            "source": anonymize(payload.get("source_ip")),
            "destination": anonymize(payload.get("destination_ip")),
            "destination_port": payload.get("destination_port"),
            "evidence": payload.get("evidence", {}),
        })
    targets = Counter(
        f"{a['destination']}:{a['destination_port']}" for a in anonymized
    )

    timeline: dict[int, dict[str, Any]] = defaultdict(
        lambda: {"packets": 0, "flows": 0, "alerts": 0, "cpu": [], "rss": []}
    )
    for beat in beats:
        slot = timeline[int((beat["epoch"] - start) // BUCKET_SECONDS)]
        slot["packets"] += beat["payload"]["packets_seen"]
        slot["flows"] += beat["payload"]["flows_processed"]
    for alert in alerts:
        timeline[int((alert["epoch"] - start) // BUCKET_SECONDS)]["alerts"] += 1
    for sample in resources:
        slot = timeline[int((sample["epoch"] - start) // BUCKET_SECONDS)]
        slot["cpu"].append(sample["cpu_percent_of_machine"])
        slot["rss"].append(sample["rss_mb"])

    summary = {
        "experiment_id": metadata["experiment_id"],
        "activity": metadata["command"][metadata["command"].index("--activity") + 1]
        if "--activity" in metadata["command"] else "",
        "minutes": round(hours * 60, 1),
        "logical_cpus": logical_cpus,
        "capture_status": dict(Counter(b["payload"]["capture_status"] for b in beats)),
        "capture_errors": sum(e["type"] == "capture.error" for e in events),
        "heartbeat_gap_max_seconds": round(max(gaps), 2) if gaps else None,
        "packets_seen": sum(packets),
        "packets_dropped_by_engine_queue": sum(b["payload"]["packets_dropped"] for b in beats),
        "packets_per_second": {
            "mean": round(sum(packets) / (hours * 3600)),
            "max_5s": round(max(packets) / 5),
        },
        "flows_processed": sum(b["payload"]["flows_processed"] for b in beats),
        "active_flows_max": max(b["payload"]["active_flows"] for b in beats),
        "cpu_percent_of_machine": {
            "mean": round(statistics.mean(cpu), 2),
            "p95": round(sorted(cpu)[int(0.95 * (len(cpu) - 1))], 2),
            "max": round(max(cpu), 2),
        },
        "cpu_cores_max": round(max(cpu) / core, 2),
        "rss_mb": {"start": round(rss[0]), "max": round(max(rss)), "end": round(rss[-1])},
        "alerts": len(alerts),
        "alerts_per_hour": round(len(alerts) / hours, 2),
        "alerts_by_kind": dict(Counter(a["kind"] for a in anonymized)),
        "alerts_by_target": dict(targets.most_common()),
        "distinct_alert_targets": len(targets),
        "timeline_10min": [
            {
                "from_minute": slot * BUCKET_SECONDS // 60,
                "packets_per_second": round(v["packets"] / BUCKET_SECONDS),
                "flows": v["flows"],
                "alerts": v["alerts"],
                "cpu_mean": round(statistics.mean(v["cpu"]), 2) if v["cpu"] else None,
                "cpu_max": round(max(v["cpu"]), 2) if v["cpu"] else None,
                "rss_max_mb": round(max(v["rss"])) if v["rss"] else None,
            }
            for slot, v in sorted(timeline.items())
        ],
    }
    return summary, anonymized


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run", type=Path)
    parser.add_argument("--logical-cpus", type=int, default=os.cpu_count() or 1,
                        help="logical CPUs of the PC that ran the test (default: this PC)")
    args = parser.parse_args()
    summary, alerts = summarize(args.run, args.logical_cpus)
    (args.run / "normal_use_summary.json").write_text(json.dumps(summary, indent=2) + "\n", "utf-8")
    with (args.run / "alerts_anonymized.jsonl").open("w", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(json.dumps(alert) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "timeline_10min"}, indent=2))
    print("\nfrom_min  pps  flows  alerts  cpu_mean  cpu_max  rss_max")
    for row in summary["timeline_10min"]:
        print(f"{row['from_minute']:>8} {row['packets_per_second']:>5} {row['flows']:>6} "
              f"{row['alerts']:>7} {row['cpu_mean']:>9} {row['cpu_max']:>8} {row['rss_max_mb']:>8}")


if __name__ == "__main__":
    main()
