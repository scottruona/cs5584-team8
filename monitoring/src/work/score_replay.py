"""Score the engine's alerts from a CICIDS2017 replay against the dataset's labels.

Labels are per IP pair: a pair with any attack row in that day's CSVs carries that
label (both directions). Alerts on such a pair count for that attack; all other
alerts are false alarms. A pair used by two attacks gets both names, e.g. "DDoS/PortScan".
Writes score.json into the replay folder.

Usage (from monitoring/src):
    python -m work.score_replay ../reports/replay_friday ../datasets/TrafficLabelling_/Friday-*.csv
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd

BENIGN = "benign"


def attack_pairs(csv_paths: list[Path]) -> dict[frozenset[str], str]:
    pairs: dict[frozenset[str], set[str]] = defaultdict(set)
    for path in csv_paths:
        frame = pd.read_csv(path, encoding="latin-1", low_memory=False, usecols=[1, 3, 84])
        frame.columns = ["source", "destination", "label"]
        frame["label"] = frame["label"].str.strip()
        attacks = frame[frame["label"] != "BENIGN"].drop_duplicates()
        for row in attacks.itertuples():
            pairs[frozenset((row.source, row.destination))].add(row.label)
    return {pair: "/".join(sorted(labels)) for pair, labels in pairs.items()}


def score(run: Path, csv_paths: list[Path]) -> dict:
    pairs = attack_pairs(csv_paths)

    def label(source: str, destination: str) -> str:
        return pairs.get(frozenset((source, destination)), BENIGN)

    alerts = [json.loads(line) for line in (run / "alerts.jsonl").read_text("utf-8").splitlines()]
    flows = pd.read_csv(run / "flows.csv")
    flows["truth"] = [
        label(s, d) for s, d in zip(flows["source_ip"], flows["destination_ip"], strict=True)
    ]

    # Alerts by kind and true label.
    by_kind: dict[str, Counter[str]] = defaultdict(Counter)
    false_alarms: dict[str, Counter[str]] = defaultdict(Counter)
    detected_hosts: dict[str, dict[str, float]] = defaultdict(dict)
    for alert in alerts:
        truth = label(alert["source_ip"], alert["destination_ip"])
        by_kind[alert["kind"]][truth] += 1
        if truth == BENIGN:
            port = alert.get("destination_port", "")
            false_alarms[alert["kind"]][
                f"{alert['source_ip']} -> {alert['destination_ip']}:{port}"
            ] += 1
        else:
            hosts = detected_hosts[f"{alert['kind']} / {truth}"]
            host = alert["source_ip"]
            hosts[host] = min(hosts.get(host, float("inf")), alert["capture_time"])

    # Attack hosts and when their attack traffic started, for detection delay.
    attack_start: dict[tuple[str, str], float] = {}
    for row in flows[flows["truth"] != BENIGN].itertuples():
        for host in (row.source_ip, row.destination_ip):
            key = (row.truth, host)
            attack_start[key] = min(attack_start.get(key, float("inf")), row.start)
    delays = {
        name: {
            host: round(when - attack_start.get((name.split(" / ")[1], host), when), 1)
            for host, when in sorted(hosts.items())
        }
        for name, hosts in detected_hosts.items()
    }

    # Flow-level Bot model verdicts (one-packet flows are never scored).
    scored = flows[flows["label"] != "too_short"]
    flow_rates = {}
    for truth, group in scored.groupby("truth"):
        flagged = int((group["label"] == "bot_suspect").sum())
        flow_rates[truth] = {
            "scored_flows": len(group),
            "bot_suspect": flagged,
            "rate": round(flagged / len(group), 5),
        }

    return {
        "alerts_by_kind_and_truth": {kind: dict(counts) for kind, counts in by_kind.items()},
        "first_alert_delay_seconds_by_host": delays,
        "false_alarm_sources": {
            kind: dict(counts.most_common(15)) for kind, counts in false_alarms.items()
        },
        "false_alarm_distinct_services": {kind: len(c) for kind, c in false_alarms.items()},
        "bot_model_flow_rates": flow_rates,
        "attack_labels": sorted(set(pairs.values())),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run", type=Path, help="replay output folder from work.replay_pcap")
    parser.add_argument("csv", type=Path, nargs="+", help="TrafficLabelling CSVs of that day")
    args = parser.parse_args()
    result = score(args.run, args.csv)
    (args.run / "score.json").write_text(json.dumps(result, indent=2), "utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as error:
        raise SystemExit(
            f"Missing input: {error.filename or error}. Run work.replay_pcap first, and give the TrafficLabelling CSV paths."
        ) from None
