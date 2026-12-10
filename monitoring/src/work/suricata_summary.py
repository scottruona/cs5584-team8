"""Score Suricata alerts on recorded testbed runs against the same ground truth as the engine.

For each run folder (testbed/runs/<id>) this reads ground_truth.jsonl and the
eve.json that Suricata wrote for that run's capture.pcapng, then reports per
attack run whether Suricata alerted, how soon (packet time), and which rules fired.

Matching uses the engine scorer's rules (testbed/host/score_experiment.py): an
alert counts for a run if it involves the run's attacker and target IPs and falls
between the run start and its end plus the grace period, before the next run from
the same source starts.

The Windows build of Suricata 8.0.8 writes local wall-clock time in eve.json but
labels it with a wrong UTC offset (-0600 in November 2026, when the local offset was
-0500). The label is ignored and the wall-clock time is read with --utc-offset.

Run from monitoring/src:
    python -m work.suricata_summary ../testbed/runs/<id> [...] --eve-root C:/suri/out/fair
where <eve-root>/<id>/eve.json is the Suricata output for that run.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testbed" / "host"))
from score_experiment import (
    DEFAULT_GRACE_SECONDS,
    GRACE_SECONDS,
    host_times,
    read_jsonl,
)


def _alert_epoch(timestamp: str, utc_offset_hours: float) -> float:
    wall = dt.datetime.fromisoformat(timestamp[:26])  # drop the mislabeled offset
    zone = dt.timezone(dt.timedelta(hours=utc_offset_hours))
    return wall.replace(tzinfo=zone).timestamp()


def score_run(run_dir: Path, eve: Path, utc_offset_hours: float) -> list[dict[str, Any]]:
    metadata = json.loads((run_dir / "metadata.json").read_text(encoding="utf-8"))
    offset = metadata.get("clock_offset_seconds") or 0.0
    runs = read_jsonl(run_dir / "ground_truth.jsonl")
    alerts = [
        event
        for event in read_jsonl(eve)
        if event.get("event_type") == "alert"
    ]
    for alert in alerts:
        alert["_epoch"] = _alert_epoch(alert["timestamp"], utc_offset_hours)
    starts = [host_times(run, offset)[0] for run in runs]
    results = []
    for run, start in zip(runs, starts, strict=True):
        _, end = host_times(run, offset)
        next_start = min(
            (s for other, s in zip(runs, starts, strict=True)
             if s > start and other.get("source_ip") == run.get("source_ip")),
            default=float("inf"),
        )
        grace = GRACE_SECONDS.get(run.get("expected_kind"), DEFAULT_GRACE_SECONDS)
        deadline = min(end + grace, next_start)
        pair = {run["source_ip"], run["destination_ip"]}
        hits = [
            a for a in alerts
            if {a.get("src_ip"), a.get("dest_ip")} == pair and start <= a["_epoch"] <= deadline
        ]
        results.append(
            {
                "run_id": run["run_id"],
                "scenario": run["scenario"],
                "detected": bool(hits),
                "first_alert_seconds": (
                    round(min(a["_epoch"] for a in hits) - start, 1) if hits else None
                ),
                "alerts": len(hits),
                "rules": dict(Counter(a["alert"]["signature"] for a in hits)),
            }
        )
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("runs", type=Path, nargs="+", help="testbed run folders")
    parser.add_argument("--eve-root", type=Path, required=True,
                        help="folder with one Suricata output folder per run id")
    parser.add_argument("--utc-offset", type=float, default=-5.0,
                        help="real UTC offset of the wall-clock times in eve.json")
    parser.add_argument("--out", type=Path, help="write all results as JSON")
    args = parser.parse_args()

    everything: dict[str, Any] = {}
    for run_dir in args.runs:
        eve = args.eve_root / run_dir.name / "eve.json"
        if not eve.exists():
            print(f"{run_dir.name}: no eve.json at {eve}")
            continue
        results = score_run(run_dir, eve, args.utc_offset)
        everything[run_dir.name] = results
        detected = sum(r["detected"] for r in results)
        print(f"{run_dir.name}: Suricata detected {detected}/{len(results)} runs")
        for r in results:
            rules = ", ".join(f"{name} x{count}" for name, count in r["rules"].items()) or "-"
            first = "-" if r["first_alert_seconds"] is None else f"{r['first_alert_seconds']} s"
            print(f"  {r['run_id']:28s} {'yes' if r['detected'] else 'no ':3s} first {first:>8s}  {rules}")
    if args.out:
        args.out.write_text(json.dumps(everything, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
