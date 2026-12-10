"""Per-run details from testbed recordings that score_experiment.py does not print.

For each run folder (testbed/runs/<id>):
- periodic_beacon alerts with their interval CV (used for the jittered beacons in the
  Diagnostic 2 figure),
- Bot model verdicts on the main beacon flows only, per run: a check-in that the
  engine splits at the first FIN leaves a short tail flow, which is excluded here
  (main flow = the flow that carries the server's reply, bwd_bytes > 0),
- for runs recorded with --compare-model, the destination ports of the flows the P2
  model flagged.

Run from monitoring/src: python -m work.testbed_details ../testbed/runs/<id> [...]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testbed" / "host"))
from score_experiment import (
    DEFAULT_GRACE_SECONDS,
    GRACE_SECONDS,
    host_times,
    read_jsonl,
)


def details(run_dir: Path) -> dict[str, Any]:
    metadata = json.loads((run_dir / "metadata.json").read_text(encoding="utf-8"))
    offset = metadata.get("clock_offset_seconds") or 0.0
    events = read_jsonl(run_dir / "engine_events.jsonl")
    periodic = [
        {
            "destination": f"{e['payload']['destination_ip']}:{e['payload']['destination_port']}",
            "interval_cv": e["payload"]["evidence"]["interval_cv"],
        }
        for e in events
        if e.get("type") == "threat.detected" and e["payload"].get("kind") == "periodic_beacon"
    ]
    flows_path = run_dir / "flows.jsonl"
    flows = read_jsonl(flows_path) if flows_path.exists() else []
    runs = []
    truth = read_jsonl(run_dir / "ground_truth.jsonl")
    starts = [host_times(run, offset)[0] for run in truth]
    for run, start in zip(truth, starts, strict=True):
        _, end = host_times(run, offset)
        # Same window as the scorer: until end + grace, cut at the next run's start.
        next_start = min((s for s in starts if s > start), default=float("inf"))
        grace = GRACE_SECONDS.get(run.get("expected_kind"), DEFAULT_GRACE_SECONDS)
        deadline = min(end + grace, next_start)
        inside = [r for r in flows if start <= r["flow"]["start_time"] < deadline]
        main = [
            r for r in inside
            if r["flow"]["destination_ip"] == run["destination_ip"]
            and r["flow"].get("bwd_bytes", 0) > 0
        ]
        entry: dict[str, Any] = {
            "run_id": run["run_id"],
            "main_flows": len(main),
            "bot_model_suspicious": sum(bool(r["detection"]["threat"]) for r in main),
        }
        flagged = [
            r["flow"]["destination_port"]
            for r in inside
            if r.get("comparison", {}).get("detection", {}).get("threat")
        ]
        # Flag counts per run are in score_experiment's results (e.g. 34/400); this adds
        # which ports they were on.
        if any("comparison" in r for r in inside):
            entry["p2_flagged_port_range"] = [min(flagged), max(flagged)] if flagged else None
        runs.append(entry)
    return {"periodic_alerts": periodic, "runs": runs}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("runs", type=Path, nargs="+")
    parser.add_argument("--out", type=Path, help="write all results as JSON")
    args = parser.parse_args()
    everything = {}
    for run_dir in args.runs:
        result = details(run_dir)
        everything[run_dir.name] = result
        print(run_dir.name)
        for alert in result["periodic_alerts"]:
            print(f"  periodic alert to {alert['destination']}: interval CV {alert['interval_cv']}")
        for run in result["runs"]:
            line = (f"  {run['run_id']:30s} Bot model suspicious "
                    f"{run['bot_model_suspicious']}/{run['main_flows']} main flows")
            if run.get("p2_flagged_port_range"):
                line += f"; P2 flagged ports {run['p2_flagged_port_range']}"
            print(line)
    if args.out:
        args.out.write_text(json.dumps(everything, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
