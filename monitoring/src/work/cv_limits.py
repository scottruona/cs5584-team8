"""Periodic rule at stricter CV limits: false alarms on Monday, ARES hosts caught on Friday.

Each limit is a full rerun of the engine's periodic rule over the raw capture, so the
300 s cooldown acts as it would live. (Filtering the alerts of the default 0.2 run would
undercount: a window held back by the cooldown at 0.2 can alert at a stricter limit.)

Usage (from monitoring/src):
    python -m work.cv_limits ..\\datasets\\pcap\\Monday-WorkingHours.pcap ^
        ..\\datasets\\pcap\\Friday-WorkingHours.pcap --out ..\\reports\\cv_limits.csv
"""

from __future__ import annotations

import argparse
import csv
from pathlib import Path
from typing import Any

from home_net_monitor.detection.periodic_detector import PeriodicConnectionDetector
from work.analyze_replay import C2
from work.replay_pcap import parse_ethernet, read_frames

CV_LIMITS = (0.001, 0.01, 0.05, 0.2)  # 0.2 = engine default (PeriodicConnectionDetector)
EXPIRE_EVERY = 5.0  # seconds of capture time, like the engine's 5 s step


def run_limits(path: Path) -> tuple[dict[float, list[dict[str, Any]]], float]:
    """Periodic alerts at every CV limit in one pass over the capture; also its length in hours."""
    detectors = {limit: PeriodicConnectionDetector(max_cv=limit) for limit in CV_LIMITS}
    alerts: dict[float, list[dict[str, Any]]] = {limit: [] for limit in CV_LIMITS}
    first = last = last_expire = None
    for timestamp, frame in read_frames(path):
        info = parse_ethernet(timestamp, frame)
        if info is None:
            continue
        first = timestamp if first is None else first
        last = timestamp
        for limit, detector in detectors.items():
            alert = detector.observe(info)
            if alert is not None:
                alerts[limit].append(alert)
        if last_expire is None or timestamp - last_expire >= EXPIRE_EVERY:
            for detector in detectors.values():
                detector.expire(timestamp)
            last_expire = timestamp
    return alerts, ((last or 0.0) - (first or 0.0)) / 3600


def table(monday: Path, friday: Path) -> list[dict[str, Any]]:
    monday_alerts, hours = run_limits(monday)
    friday_alerts, _ = run_limits(friday)
    # Hosts with a periodic false alarm at the default limit; the same divisor for every row.
    hosts = len({a["source_ip"] for a in monday_alerts[0.2]})
    ares_hosts = {a["source_ip"] for a in friday_alerts[0.2] if a["destination_ip"] == C2}
    rows = []
    for limit in CV_LIMITS:
        alerts = monday_alerts[limit]
        rows.append({
            "cv_limit": limit,
            "monday_false_alarms": len(alerts),
            "per_host_hour": round(len(alerts) / hosts / hours, 2),
            "monday_services_alerting": len(
                {(a["source_ip"], a["destination_ip"], a["destination_port"]) for a in alerts}
            ),
            "ares_hosts_caught": len(
                {a["source_ip"] for a in friday_alerts[limit] if a["destination_ip"] == C2}
            ),
            "ares_hosts": len(ares_hosts),
        })
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("monday", type=Path, help="Monday-WorkingHours.pcap (benign only)")
    parser.add_argument("friday", type=Path, help="Friday-WorkingHours.pcap (ARES bot)")
    parser.add_argument("--out", type=Path, default=Path("../reports/cv_limits.csv"))
    args = parser.parse_args()

    rows = table(args.monday, args.friday)
    with args.out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print("CV limit | Monday false alarms (per host-hour) | services | ARES hosts caught")
    for row in rows:
        print(f"  {row['cv_limit']:<6} | {row['monday_false_alarms']:4d} ({row['per_host_hour']}) | "
              f"{row['monday_services_alerting']:3d} | {row['ares_hosts_caught']}/{row['ares_hosts']}")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
