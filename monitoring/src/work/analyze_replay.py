"""Analysis of the CICIDS2017 replays (Friday: ARES bot and attacks; Monday: benign only).

Builds on work.score_replay's counts:
- Monday false alarms of the periodic rule per host-hour, and their top ports.
- False-alarm causes by destination port (internal FTP / file sharing / directory vs.
  external web / mail), for Monday and Friday's benign traffic.
- CV-limit table: false alarms and bots caught at stricter limits (cv_limits.csv).
- ARES check-in timing, and when the Bot model fired.
- Attacker scan bursts (needs flows.csv) and whether the scan rule alerted on each.

Usage (from monitoring/src): python -m work.analyze_replay
  -> ../reports/replay_analysis.json and ../reports/cv_limits.csv
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import ipaddress
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import pandas as pd

# CICIDS2017 Friday, from the dataset description: ARES C2 server and the attacker.
C2 = "205.174.165.73"
BOT_VICTIMS = ("192.168.10.5", "192.168.10.8", "192.168.10.9", "192.168.10.14", "192.168.10.15")
ATTACKER = "172.16.0.1"
SCAN_TARGET = "192.168.10.50"
# False-alarm causes, grouped by destination port. Internal = private destination address.
INTERNAL_CAUSES = {
    "FTP": {21},
    "Windows file sharing (SMB, NetBIOS)": {139, 445},
    "Directory service (LDAP, Global Catalog, Kerberos, RPC)": {88, 135, 389, 3268},
}
EXTERNAL_CAUSES = {"Web (HTTP, HTTPS)": {80, 443}, "Mail (SMTPS)": {465, 587}}
# The dataset's local clock (ADT, UTC-3); its documented attack times match this.
LOCAL = dt.timezone(dt.timedelta(hours=-3))
CV_LIMITS = (0.001, 0.01, 0.05, 0.2)  # 0.2 is the engine default
BURST_GAP_SECONDS = 30.0  # a longer gap between attacker flows starts a new burst
MIN_BURST_PORTS = 20  # the scan rule's port threshold


def _alerts(run: Path) -> list[dict[str, Any]]:
    with (run / "alerts.jsonl").open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


def _hours(run: Path) -> float:
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    return (summary["last_packet"] - summary["first_packet"]) / 3600


def _clock(epoch: float) -> str:
    return dt.datetime.fromtimestamp(epoch, LOCAL).strftime("%H:%M:%S")


def monday_false_alarms(run: Path) -> dict[str, Any]:
    periodic = [a for a in _alerts(run) if a["kind"] == "periodic_beacon"]
    hosts = {a["source_ip"] for a in periodic}
    hours = _hours(run)
    external = [a for a in periodic if not ipaddress.ip_address(a["destination_ip"]).is_private]
    services = {(a["source_ip"], a["destination_ip"], a["destination_port"]) for a in periodic}
    return {
        "hours": hours,
        "alerts": len(periodic),
        "hosts": len(hosts),
        "per_host_hour": len(periodic) / len(hosts) / hours,
        "services": len(services),
        "external_destination_alerts": len(external),
        "external_destination_services": len(
            {(a["source_ip"], a["destination_ip"], a["destination_port"]) for a in external}
        ),
        "alerts_by_port": dict(Counter(a["destination_port"] for a in periodic).most_common(10)),
        "scan_alerts": sum(a["kind"] == "port_scan" for a in _alerts(run)),
    }


def _is_attack(alert: dict[str, Any]) -> bool:
    """Friday attack pairs from the dataset description; matches work.score_replay's labels."""
    pair = {alert["source_ip"], alert["destination_ip"]}
    return C2 in pair or pair == {ATTACKER, SCAN_TARGET}


def false_alarm_causes(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group false alarms by where they went (internal / external) and by service."""
    rows: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        port = alert.get("destination_port")
        external = not ipaddress.ip_address(alert["destination_ip"]).is_private
        causes = EXTERNAL_CAUSES if external else INTERNAL_CAUSES
        cause = next((name for name, ports in causes.items() if port in ports), "Other")
        key = f"{'External' if external else 'Internal'}: {cause}"
        row = rows.setdefault(key, {"cause": key, "alerts": 0, "services": set(), "ports": Counter()})
        row["alerts"] += 1
        row["services"].add((alert["source_ip"], alert["destination_ip"], port))
        row["ports"][port] += 1
    total = len(alerts)
    return [
        {
            "cause": row["cause"],
            "alerts": row["alerts"],
            "share": round(row["alerts"] / total, 4),
            "services": len(row["services"]),
            "ports": dict(row["ports"].most_common()),
        }
        for row in sorted(rows.values(), key=lambda r: -r["alerts"])
    ]


def cv_limit_table(monday: Path, friday: Path) -> list[dict[str, Any]]:
    benign = defaultdict(list)
    hours = _hours(monday)
    periodic = [a for a in _alerts(monday) if a["kind"] == "periodic_beacon"]
    hosts = len({a["source_ip"] for a in periodic})
    for a in periodic:
        benign[(a["source_ip"], a["destination_ip"], a["destination_port"])].append(
            a["evidence"]["interval_cv"]
        )
    ares = defaultdict(list)
    for a in _alerts(friday):
        if a["kind"] == "periodic_beacon" and C2 in (a["source_ip"], a["destination_ip"]):
            ares[a["source_ip"]].append(a["evidence"]["interval_cv"])
    rows = []
    for limit in CV_LIMITS:
        alerts = sum(sum(cv <= limit for cv in cvs) for cvs in benign.values())
        rows.append(
            {
                "cv_limit": limit,
                "monday_false_alarms": alerts,
                "per_host_hour": round(alerts / hosts / hours, 2),
                "monday_services_alerting": sum(
                    any(cv <= limit for cv in cvs) for cvs in benign.values()
                ),
                "ares_hosts_caught": sum(any(cv <= limit for cv in cvs) for cvs in ares.values()),
                "ares_hosts": len(ares),
            }
        )
    return rows


def ares(friday: Path) -> dict[str, Any]:
    alerts = _alerts(friday)
    periodic = [
        a for a in alerts if a["kind"] == "periodic_beacon" and C2 in (a["source_ip"], a["destination_ip"])
    ]
    bot_model = sorted(
        a["capture_time"]
        for a in alerts
        if a["kind"] == "botnet_beacon" and C2 in (a["source_ip"], a["destination_ip"])
    )
    benign_cv = [
        a["evidence"]["interval_cv"]
        for a in _alerts(friday.parent / "replay_monday")
        if a["kind"] == "periodic_beacon"
    ] if (friday.parent / "replay_monday").exists() else []
    return {
        "periodic_alerts": len(periodic),
        "median_alert_cv": statistics.median(a["evidence"]["interval_cv"] for a in periodic),
        "median_checkin_period_seconds": statistics.median(
            a["evidence"]["mean_interval_seconds"] for a in periodic
        ),
        "monday_benign_median_alert_cv": statistics.median(benign_cv) if benign_cv else None,
        "bot_model_alerts": len(bot_model),
        "bot_model_first_local": _clock(bot_model[0]) if bot_model else None,
        "bot_model_last_local": _clock(bot_model[-1]) if bot_model else None,
    }


def scan_bursts(friday: Path) -> list[dict[str, Any]]:
    flows = pd.read_csv(
        friday / "flows.csv", usecols=["start", "source_ip", "destination_ip", "destination_port"]
    )
    attack = flows[
        (flows["source_ip"] == ATTACKER) & (flows["destination_ip"] == SCAN_TARGET)
    ].sort_values("start")
    times = attack["start"].to_numpy()
    cuts = [0] + [i + 1 for i in range(len(times) - 1) if times[i + 1] - times[i] > BURST_GAP_SECONDS]
    scan_alerts = [
        a for a in _alerts(friday) if a["kind"] == "port_scan" and a["source_ip"] == ATTACKER
    ]
    bursts = []
    for start, end in zip(cuts, cuts[1:] + [len(times)], strict=True):
        segment = attack.iloc[start:end]
        ports = int(segment["destination_port"].nunique())
        if ports < MIN_BURST_PORTS:
            continue
        first, last = float(times[start]), float(times[end - 1])
        hits = [a for a in scan_alerts if first <= a["capture_time"] <= last + 10]
        bursts.append(
            {
                "start_local": _clock(first),
                "end_local": _clock(last),
                "flows": end - start,
                "distinct_ports": ports,
                "alerted": bool(hits),
                "first_alert_delay_seconds": (
                    round(min(a["capture_time"] for a in hits) - first, 1) if hits else None
                ),
            }
        )
    return bursts


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reports", type=Path, default=root / "reports",
                        help="folder holding replay_friday/ and replay_monday/ (default: reports)")
    args = parser.parse_args()
    monday, friday = args.reports / "replay_monday", args.reports / "replay_friday"

    # flows.csv (80 MB for Friday) is not in the committed samples; without it the
    # scan-burst check is skipped and everything else still runs.
    has_flows = (friday / "flows.csv").exists()
    friday_false = [a for a in _alerts(friday) if not _is_attack(a)]
    result = {
        "monday": monday_false_alarms(monday),
        "false_alarm_causes": {
            "monday": false_alarm_causes(_alerts(monday)),
            "friday_benign": false_alarm_causes(friday_false),
        },
        "cv_limits": cv_limit_table(monday, friday),
        "ares": ares(friday),
        "scan_bursts": scan_bursts(friday) if has_flows else None,
        "friday_hours": _hours(friday),
    }
    (args.reports / "replay_analysis.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    with (args.reports / "cv_limits.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(result["cv_limits"][0]))
        writer.writeheader()
        writer.writerows(result["cv_limits"])

    m = result["monday"]
    print(f"Monday ({m['hours']:.2f} h): {m['alerts']} periodic false alarms, {m['hosts']} hosts, "
          f"{m['per_host_hour']:.1f} per host-hour, {m['services']} services; "
          f"external destinations {m['external_destination_alerts']}; scan alerts {m['scan_alerts']}")
    print(f"  by port: {m['alerts_by_port']}")
    for day, rows in result["false_alarm_causes"].items():
        total = sum(row["alerts"] for row in rows)
        print(f"False alarm causes, {day} ({total} alerts, all detectors):")
        for row in rows:
            print(f"  {row['cause']:<66} {row['alerts']:4d} ({row['share'] * 100:4.1f}%), "
                  f"{row['services']:3d} services, ports {row['ports']}")
    print("CV limit | Monday false alarms (per host-hour) | services | ARES hosts caught")
    for row in result["cv_limits"]:
        print(f"  {row['cv_limit']:<6} | {row['monday_false_alarms']:4d} ({row['per_host_hour']}) | "
              f"{row['monday_services_alerting']:3d} | {row['ares_hosts_caught']}/{row['ares_hosts']}")
    a = result["ares"]
    print(f"ARES: median alert CV {a['median_alert_cv']}, check-in period "
          f"{a['median_checkin_period_seconds']:.1f} s; Bot model alerts {a['bot_model_alerts']} "
          f"from {a['bot_model_first_local']} to {a['bot_model_last_local']} (local time)")
    if has_flows:
        print("Attacker scan bursts (>= 20 ports):")
    else:
        print(f"Attacker scan bursts: skipped, {friday / 'flows.csv'} not found "
              "(written by work.replay_pcap)")
    for b in result["scan_bursts"] or []:
        print(f"  {b['start_local']}-{b['end_local']} {b['distinct_ports']:4d} ports, "
              f"{b['flows']:6d} flows: {'alerted' if b['alerted'] else 'no alert'}"
              + (f" after {b['first_alert_delay_seconds']} s" if b["alerted"] else ""))
    print(f"\nWrote {args.reports / 'replay_analysis.json'} and {args.reports / 'cv_limits.csv'}")


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as error:
        raise SystemExit(
            f"Missing input: {error.filename or error}. Run the replays first, or use the sample data: --reports ../samples/reports"
        ) from None
