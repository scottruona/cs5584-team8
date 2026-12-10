"""Detection rate, miss rate (FNR) and precision for each detector and test set.

Live testbed runs and CICIDS2017 replays are kept apart: the testbed has one attacker
on a host-only network, the replays have a full office network.

Definitions
- Live testbed: one attack = one run of a scenario that the scorer judged valid.
  Detected = the expected alert kind arrived inside the run's window
  (testbed/host/score_experiment.py). Precision = alerts of that kind matched to a
  run / all alerts of that kind in the same experiments.
- Replay: one attack = one attacking host from the dataset description (5 ARES bot
  victims; 1 port-scan attacker, plus its scan bursts when flows.csv is present).
  Precision is counted over alerts: "intended" = on the attack the detector is
  built for; "any attack" = on any labeled attack traffic.
- Bot model, per flow: share of the Friday Bot flows flagged (recall) and share of
  flagged flows that are Bot flows (precision).
- Monday has no attacks, so only the false alarm rate is given.

Live runs not counted: 20261109-231250_scan was a smoke test whose second scan
started 5 s after the first, inside the scan rule's 60 s cooldown, so it was merged
into the first alert by design.

Run from monitoring/src after work.score_replay and testbed scoring:
    python -m work.detection_table
    python -m work.detection_table --runs ../samples/testbed_runs --reports ../samples/reports
Output: <reports>/detection_table.csv and a console table.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any

from work.analyze_replay import ATTACKER, BOT_VICTIMS, monday_false_alarms, scan_bursts

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testbed" / "host"))
from score_experiment import _score_runs, alert_kind, read_jsonl

JITTER_RUNS = [
    "20261112-004350_beacon",
    "20261112-004733_beacon",
    "20261112-005121_beacon",
    "20261116-223416_beacon",
    "20261116-224009_beacon",
    "20261116-224412_beacon",
]
SHAPE_CHECK_RUNS = ["20261111-175214_beacon", "20261111-182457_beacon"]
SIZE_SWEEP_RUN = "20261112-002442_beacon"
# (test, detector, experiment ids)
LIVE_TESTS: list[tuple[str, str, list[str]]] = [
    ("Live: nmap scans, 3 SYN + 3 connect", "port_scan", ["20261111-235513_scan"]),
    ("Live: beacons, jitter 0 / 0.3 / 0.6, two sessions", "periodic_beacon", JITTER_RUNS),
    ("Live: default-size beacons", "botnet_beacon", JITTER_RUNS + SHAPE_CHECK_RUNS),
    ("Live: message-size sweep (1 of 8 sizes in the CICIDS band)", "botnet_beacon",
     [SIZE_SWEEP_RUN]),
]
COLUMNS = [
    "test", "detector", "attacks", "detected", "detection_rate", "fnr",
    "alerts", "alerts_on_intended_attack", "precision",
    "alerts_on_any_attack", "precision_any_attack", "note",
]


def _rate(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def live_row(runs_root: Path, test: str, kind: str, experiments: list[str]) -> dict[str, Any]:
    attacks = detected = alerts_total = alerts_matched = 0
    for experiment in experiments:
        folder = runs_root / experiment
        metadata = json.loads((folder / "metadata.json").read_text("utf-8"))
        runs = read_jsonl(folder / "ground_truth.jsonl")
        events = read_jsonl(folder / "engine_events.jsonl")
        alerts = [e for e in events if e.get("type") == "threat.detected"]
        flows = sum(
            e["payload"].get("flows_processed", 0)
            for e in events
            if e.get("type") == "monitoring.heartbeat"
        )
        results, matched = _score_runs(
            runs,
            alerts,
            metadata.get("clock_offset_seconds") or 0.0,
            events[0]["epoch"] if events else None,
            events[-1]["epoch"] if events else None,
            flows,
        )
        for result in results:
            if result["kind"] == kind and result["valid"]:
                attacks += 1
                detected += int(bool(result["detected"]))
        of_kind = [i for i, alert in enumerate(alerts) if alert_kind(alert) == kind]
        alerts_total += len(of_kind)
        alerts_matched += sum(i in matched for i in of_kind)
    return {
        "test": test,
        "detector": kind,
        "attacks": attacks,
        "detected": detected,
        "detection_rate": _rate(detected, attacks),
        "fnr": _rate(attacks - detected, attacks),
        "alerts": alerts_total,
        "alerts_on_intended_attack": alerts_matched,
        "precision": _rate(alerts_matched, alerts_total),
        "alerts_on_any_attack": alerts_matched,
        "precision_any_attack": _rate(alerts_matched, alerts_total),
        "note": f"{len(experiments)} experiment(s)",
    }


def replay_rows(reports: Path) -> list[dict[str, Any]]:
    friday = reports / "replay_friday"
    score = json.loads((friday / "score.json").read_text("utf-8"))
    by_kind = score["alerts_by_kind_and_truth"]
    first_alerts = score["first_alert_delay_seconds_by_host"]

    def row(test: str, kind: str, intended: str, attackers: set[str], note: str) -> dict:
        counts = by_kind.get(kind, {})
        total = sum(counts.values())
        on_target = counts.get(intended, 0)
        on_attack = total - counts.get("benign", 0)
        caught = set(first_alerts.get(f"{kind} / {intended}", {})) & attackers
        return {
            "test": test,
            "detector": kind,
            "attacks": len(attackers),
            "detected": len(caught),
            "detection_rate": _rate(len(caught), len(attackers)),
            "fnr": _rate(len(attackers) - len(caught), len(attackers)),
            "alerts": total,
            "alerts_on_intended_attack": on_target,
            "precision": _rate(on_target, total),
            "alerts_on_any_attack": on_attack,
            "precision_any_attack": _rate(on_attack, total),
            "note": note,
        }

    victims = set(BOT_VICTIMS)
    rows = [
        row("Replay Friday: ARES bot victims", "botnet_beacon", "Bot", victims,
            "most alerts are on the port scan, about one per scanned port"),
        row("Replay Friday: ARES bot victims", "periodic_beacon", "Bot", victims,
            "most alerts are on the port scan, about one per scanned port"),
        row("Replay Friday: port-scan attacker", "port_scan", "DDoS/PortScan", {ATTACKER},
            "the scan and DDoS share one IP pair in the labels"),
    ]
    if (friday / "flows.csv").exists():
        bursts = scan_bursts(friday)
        caught = sum(b["alerted"] for b in bursts)
        rows.append({
            **rows[-1],
            "test": "Replay Friday: scan bursts (>= 20 ports)",
            "attacks": len(bursts),
            "detected": caught,
            "detection_rate": _rate(caught, len(bursts)),
            "fnr": _rate(len(bursts) - caught, len(bursts)),
            "note": "missed: " + ", ".join(
                f"{b['start_local']} ({b['distinct_ports']} ports)" for b in bursts if not b["alerted"]
            ) or "none missed",
        })

    flows = score["bot_model_flow_rates"]
    bot = flows["Bot"]
    flagged = sum(group["bot_suspect"] for group in flows.values())
    rows.append({
        "test": "Replay Friday: Bot flows (per flow)",
        "detector": "bot model (flow)",
        "attacks": bot["scored_flows"],
        "detected": bot["bot_suspect"],
        "detection_rate": _rate(bot["bot_suspect"], bot["scored_flows"]),
        "fnr": _rate(bot["scored_flows"] - bot["bot_suspect"], bot["scored_flows"]),
        "alerts": flagged,
        "alerts_on_intended_attack": bot["bot_suspect"],
        "precision": _rate(bot["bot_suspect"], flagged),
        "alerts_on_any_attack": flagged - flows.get("benign", {}).get("bot_suspect", 0),
        "precision_any_attack": _rate(
            flagged - flows.get("benign", {}).get("bot_suspect", 0), flagged
        ),
        "note": "flagged flows, not alerts; an alert needs 5 in 300 s",
    })

    monday = monday_false_alarms(reports / "replay_monday")
    rows.append({
        "test": "Replay Monday: no attacks",
        "detector": "periodic_beacon",
        "attacks": 0, "detected": 0, "detection_rate": None, "fnr": None,
        "alerts": monday["alerts"],
        "alerts_on_intended_attack": 0, "precision": None,
        "alerts_on_any_attack": 0, "precision_any_attack": None,
        "note": f"{monday['per_host_hour']:.2f} false alarms per host-hour; "
                f"scan alerts {monday['scan_alerts']}",
    })
    return rows


def _pct(value: float | None) -> str:
    return "-" if value is None else f"{value * 100:.1f}%"


def main() -> None:
    monitoring = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=Path, default=monitoring / "testbed" / "runs")
    parser.add_argument("--reports", type=Path, default=monitoring / "reports")
    args = parser.parse_args()

    rows = [live_row(args.runs, *test) for test in LIVE_TESTS] + replay_rows(args.reports)
    out = args.reports / "detection_table.csv"
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"{'Test':<58} {'Detector':<17} {'Det.':>9} {'FNR':>7} {'Alerts':>7} "
          f"{'Prec.':>7} {'Prec.any':>8}  Note")
    for r in rows:
        print(f"{r['test']:<58} {r['detector']:<17} {r['detected']:>4}/{r['attacks']:<4} "
              f"{_pct(r['fnr']):>7} {r['alerts']:>7} {_pct(r['precision']):>7} "
              f"{_pct(r['precision_any_attack']):>8}  {r['note']}")
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
