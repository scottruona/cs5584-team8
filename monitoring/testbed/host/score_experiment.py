"""Score a testbed experiment: did the expected alert arrive in each run's time window?

Compares ground_truth.jsonl (what was done, when) with engine_events.jsonl and writes
results.json and results.md. Runs that cannot be judged (generator failed, engine not
running for the whole run, no flows seen) are marked invalid, not counted as misses.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

# Time allowed after a run ends for its alert to arrive. Beacon alerts can come late:
# the Bot model only sees a flow after it ends (up to the 120 s flow timeout).
GRACE_SECONDS = {"port_scan": 10.0, "botnet_beacon": 120.0, "periodic_beacon": 120.0}
# Flows are attributed to a run by their start time, with this much slack (seconds).
FLOW_SLACK_SECONDS = 1.0
DEFAULT_GRACE_SECONDS = 10.0
# A run counts as observed if the engine's events cover it, give or take this much.
COVERAGE_TOLERANCE_SECONDS = 10.0


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def alert_kind(event: dict[str, Any]) -> str | None:
    payload = event.get("payload", {})
    return payload.get("kind") or payload.get("detection", {}).get("label")


def alert_source(event: dict[str, Any]) -> str | None:
    payload = event.get("payload", {})
    return payload.get("source_ip") or payload.get("flow", {}).get("source_ip")


def host_times(run: dict[str, Any], clock_offset: float) -> tuple[float, float]:
    offset = clock_offset if run.get("clock") == "vm" else 0.0
    return run["start_epoch"] + offset, run["end_epoch"] + offset


def invalid_reason(
    run: dict[str, Any],
    start: float,
    end: float,
    first_event: float | None,
    last_event: float | None,
    flows_processed: int,
) -> str | None:
    if run.get("exit_code", 0) != 0:
        return "traffic generator failed"
    if first_event is None or last_event is None:
        return "no engine events recorded"
    if start < first_event - COVERAGE_TOLERANCE_SECONDS:
        return "engine started after the run began"
    if end > last_event + COVERAGE_TOLERANCE_SECONDS:
        return "engine stopped before the run ended"
    if flows_processed == 0:
        return "engine processed no flows (capture not working)"
    return None


def _heartbeat_total(events: list[dict[str, Any]], field: str) -> int:
    return sum(
        event.get("payload", {}).get(field, 0)
        for event in events
        if event.get("type") == "monitoring.heartbeat"
    )


def _score_runs(
    runs: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    clock_offset: float,
    first_event: float | None,
    last_event: float | None,
    flows_processed: int,
) -> tuple[list[dict[str, Any]], set[int]]:
    """One result per run and expected alert kind.

    A run that lists several expected kinds (a beacon is checked by the ML+repetition
    rule and by the timing rule) is scored once per kind, as '<scenario> [<kind>]'.
    """
    matched: set[int] = set()
    results = []
    starts = [host_times(run, clock_offset)[0] for run in runs]
    for run in runs:
        start, end = host_times(run, clock_offset)
        # An alert after the next run from the same source has begun belongs to that run.
        next_start = min(
            (
                other_start
                for other, other_start in zip(runs, starts, strict=True)
                if other_start > start and other.get("source_ip") == run.get("source_ip")
            ),
            default=float("inf"),
        )
        reason = invalid_reason(run, start, end, first_event, last_event, flows_processed)
        kinds = run.get("expected_kinds") or [run.get("expected_kind")]
        for expected in kinds:
            scenario = run["scenario"] if len(kinds) == 1 else f"{run['scenario']} [{expected}]"
            result: dict[str, Any] = {
                "run_id": run["run_id"],
                "scenario": scenario,
                "kind": expected,
                "valid": reason is None,
                "invalid_reason": reason,
                "detected": None,
                "latency_seconds": None,
            }
            if expected is not None:
                deadline = min(
                    end + GRACE_SECONDS.get(expected, DEFAULT_GRACE_SECONDS), next_start
                )
                hits = [
                    index
                    for index, alert in enumerate(alerts)
                    if alert_kind(alert) == expected
                    and start <= alert["epoch"] <= deadline
                    and alert_source(alert) in (None, run.get("source_ip"))
                ]
                matched.update(hits)
                if reason is None:
                    result["detected"] = bool(hits)
                    if hits:
                        result["latency_seconds"] = min(alerts[i]["epoch"] for i in hits) - start
            results.append(result)
    return results, matched


def flow_stats(
    run: dict[str, Any], flows: list[dict[str, Any]], clock_offset: float
) -> dict[str, Any]:
    """How the flow models judged the flows of one run.

    A flow belongs to the run when it goes between the run's two hosts (either
    direction, so the flow table's choice of source does not matter), on the run's
    port if it has one, and starts inside the run. The verdict time is the record
    time, which is when the flow ended and the engine scored it.
    """
    start, end = host_times(run, clock_offset)
    hosts = {run.get("source_ip"), run.get("destination_ip")}
    port = run.get("destination_port")
    selected = []
    for record in flows:
        flow = record["flow"]
        if {flow["source_ip"], flow["destination_ip"]} != hosts:
            continue
        if port is not None and port not in (flow["source_port"], flow["destination_port"]):
            continue
        if start - FLOW_SLACK_SECONDS <= flow["start_time"] <= end + FLOW_SLACK_SECONDS:
            selected.append(record)

    unscored = ("too_short", "not_evaluated")
    scored = [r for r in selected if r["detection"]["label"] not in unscored]
    stats: dict[str, Any] = {
        "flows": len(selected),
        "one_packet_flows": sum(r["flow"]["packet_count"] <= 1 for r in selected),
        "model_scored": len(scored),
        "model_suspicious": sum(r["detection"]["threat"] for r in scored),
        "model_max_score": max((r["detection"]["score"] for r in scored), default=None),
    }
    compared = [r for r in selected if "comparison" in r]
    if compared:
        threats = [r for r in compared if r["comparison"]["detection"]["threat"]]
        stats["p2_flows"] = len(compared)
        stats["p2_threat_flows"] = len(threats)
        stats["p2_first_verdict_seconds"] = (
            min(r["epoch"] for r in threats) - start if threats else None
        )
        ends = [r["flow"]["end_reason"] for r in compared]
        stats["end_reasons"] = {reason: ends.count(reason) for reason in sorted(set(ends))}
    return stats


def score(experiment_dir: Path) -> dict[str, Any]:
    metadata_path = experiment_dir / "metadata.json"
    metadata = json.loads(metadata_path.read_text("utf-8")) if metadata_path.is_file() else {}
    clock_offset = metadata.get("clock_offset_seconds")
    runs = read_jsonl(experiment_dir / "ground_truth.jsonl")
    events = read_jsonl(experiment_dir / "engine_events.jsonl")
    alerts = [event for event in events if event.get("type") == "threat.detected"]
    flows_processed = _heartbeat_total(events, "flows_processed")
    first_event = events[0]["epoch"] if events else None
    last_event = events[-1]["epoch"] if events else None

    warnings: list[str] = []
    if not runs:
        warnings.append("ground_truth.jsonl is missing or empty")
    if clock_offset is None:
        if any(run.get("clock") == "vm" for run in runs):
            warnings.append("VM clock offset was not measured; latencies assume synced clocks")
        clock_offset = 0.0
    if not events:
        warnings.append("engine_events.jsonl is missing or empty")
    elif flows_processed == 0:
        warnings.append("Engine processed no flows; detection results are not meaningful")

    run_results, matched = _score_runs(
        runs, alerts, clock_offset, first_event, last_event, flows_processed
    )
    flows = read_jsonl(experiment_dir / "flows.jsonl")
    if flows:
        by_run = {run["run_id"]: flow_stats(run, flows, clock_offset) for run in runs}
        for result in run_results:
            result["flow_stats"] = by_run[result["run_id"]]

    scenarios: dict[str, dict[str, Any]] = {}
    for result in run_results:
        row = scenarios.setdefault(
            result["scenario"],
            {"runs": 0, "valid_runs": 0, "detected": 0, "latencies": []},
        )
        row["runs"] += 1
        row["valid_runs"] += int(result["valid"])
        row["detected"] += int(bool(result["detected"]))
        if result["latency_seconds"] is not None:
            row["latencies"].append(result["latency_seconds"])

    observed_seconds = (last_event - first_event) if events else 0.0
    unmatched = len(alerts) - len(matched)
    summary: dict[str, Any] = {
        "experiment_id": metadata.get("experiment_id", experiment_dir.name),
        "warnings": warnings,
        "clock_offset_seconds": clock_offset,
        "engine": {
            "events": len(events),
            "alerts": len(alerts),
            "flows_processed": flows_processed,
            "packets_seen": _heartbeat_total(events, "packets_seen"),
            "observed_seconds": observed_seconds,
        },
        "scenarios": scenarios,
        "unmatched_alerts": unmatched,
        "unmatched_alerts_per_hour": (
            unmatched / (observed_seconds / 3600) if observed_seconds > 0 else None
        ),
        "runs": run_results,
    }
    resources = read_jsonl(experiment_dir / "resources.jsonl")
    if resources:
        cpu = [sample["cpu_percent_of_machine"] for sample in resources]
        summary["resources"] = {
            "samples": len(resources),
            "cpu_avg_percent": sum(cpu) / len(cpu),
            "cpu_max_percent": max(cpu),
            "rss_max_mb": max(sample["rss_mb"] for sample in resources),
        }
    return summary


def to_markdown(summary: dict[str, Any]) -> str:
    lines = [f"# Results: {summary['experiment_id']}", ""]
    for warning in summary["warnings"]:
        lines.append(f"**WARNING: {warning}**")
    if summary["warnings"]:
        lines.append("")
    lines += [
        "| Scenario | Detected / valid runs | Invalid | Mean latency (s) | Max latency (s) |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, row in sorted(summary["scenarios"].items()):
        latencies = row["latencies"]
        mean = f"{sum(latencies) / len(latencies):.1f}" if latencies else "-"
        largest = f"{max(latencies):.1f}" if latencies else "-"
        lines.append(
            f"| {name} | {row['detected']} / {row['valid_runs']} | "
            f"{row['runs'] - row['valid_runs']} | {mean} | {largest} |"
        )
    engine = summary["engine"]
    per_hour = summary["unmatched_alerts_per_hour"]
    rate = f"{per_hour:.2f}" if per_hour is not None else "-"
    lines += [
        "",
        (
            f"- Engine: {engine['events']} events, {engine['flows_processed']} flows, "
            f"{engine['alerts']} alerts over {engine['observed_seconds']:.0f} s"
        ),
        f"- Alerts matching no run: {summary['unmatched_alerts']} ({rate} per hour)",
        f"- VM clock offset: {summary['clock_offset_seconds']:+.3f} s",
    ]
    resources = summary.get("resources")
    if resources:
        lines.append(
            f"- CPU avg {resources['cpu_avg_percent']:.2f}%, "
            f"max {resources['cpu_max_percent']:.2f}%, "
            f"RSS max {resources['rss_max_mb']:.0f} MB ({resources['samples']} samples)"
        )
    lines += _flow_table(summary["runs"])
    invalid = [run for run in summary["runs"] if not run["valid"]]
    if invalid:
        lines += ["", "Invalid runs:"]
        lines += [f"- {run['run_id']}: {run['invalid_reason']}" for run in invalid]
    return "\n".join(lines) + "\n"


def _number(value: float | None, digits: int) -> str:
    return "-" if value is None else f"{value:.{digits}f}"


def _flow_table(runs: list[dict[str, Any]]) -> list[str]:
    seen: set[str] = set()
    rows = []
    for run in runs:
        stats = run.get("flow_stats")
        if stats is None or run["run_id"] in seen:
            continue
        seen.add(run["run_id"])
        rows.append(
            f"| {run['run_id']} | {stats['flows']} | {stats['one_packet_flows']} | "
            f"{stats['model_suspicious']} / {stats['model_scored']} | "
            f"{_number(stats['model_max_score'], 3)} | "
            f"{stats.get('p2_threat_flows', '-')} / {stats.get('p2_flows', '-')} | "
            f"{_number(stats.get('p2_first_verdict_seconds'), 1)} |"
        )
    if not rows:
        return []
    return [
        "",
        "Flows per run (Bot model = per-flow ML; P2 = comparison only, never alerted):",
        "",
        (
            "| Run | Flows | 1-packet | Bot model suspicious / scored | Bot max score "
            "| P2 threat / flows | P2 first verdict (s) |"
        ),
        "|---|---:|---:|---:|---:|---:|---:|",
        *rows,
    ]


def write_results(experiment_dir: Path) -> dict[str, Any]:
    summary = score(experiment_dir)
    (experiment_dir / "results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (experiment_dir / "results.md").write_text(to_markdown(summary), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment_dir", type=Path, help="run folder, testbed/runs/<id>")
    args = parser.parse_args()
    print(to_markdown(write_results(args.experiment_dir)))


if __name__ == "__main__":
    main()
