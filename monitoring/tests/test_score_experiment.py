"""Tests for the testbed scorer and the testbed safety guards."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from run_scans import require_testbed_target
from score_experiment import score, to_markdown


def _write(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), "utf-8")


def _heartbeat(epoch: float, flows: int = 5) -> dict:
    return {"epoch": epoch, "type": "monitoring.heartbeat", "payload": {"flows_processed": flows}}


def _alert(epoch: float, kind: str = "port_scan", source: str = "192.168.56.20") -> dict:
    return {
        "epoch": epoch,
        "type": "threat.detected",
        "payload": {"kind": kind, "source_ip": source},
    }


def _run(run_id: str, start: float, end: float, clock: str = "host", code: int = 0) -> dict:
    return {
        "run_id": run_id,
        "scenario": "scan_syn",
        "expected_kind": "port_scan",
        "source_ip": "192.168.56.20",
        "clock": clock,
        "start_epoch": start,
        "end_epoch": end,
        "exit_code": code,
    }


def test_detected_missed_and_unmatched_alerts(tmp_path: Path) -> None:
    _write(tmp_path / "ground_truth.jsonl", [_run("a", 100, 120), _run("b", 200, 220)])
    _write(
        tmp_path / "engine_events.jsonl",
        [_heartbeat(90), _alert(104), _alert(150), _heartbeat(300)],
    )

    result = score(tmp_path)

    row = result["scenarios"]["scan_syn"]
    assert (row["detected"], row["valid_runs"]) == (1, 2)
    assert row["latencies"] == [4]
    assert result["unmatched_alerts"] == 1


def test_vm_clock_offset_is_applied(tmp_path: Path) -> None:
    (tmp_path / "metadata.json").write_text(json.dumps({"clock_offset_seconds": 50.0}), "utf-8")
    _write(tmp_path / "ground_truth.jsonl", [_run("a", 50, 70, clock="vm")])
    _write(tmp_path / "engine_events.jsonl", [_heartbeat(90), _alert(103), _heartbeat(200)])

    result = score(tmp_path)

    assert result["scenarios"]["scan_syn"]["latencies"] == [3]


def test_zero_flows_is_invalid_not_missed(tmp_path: Path) -> None:
    _write(tmp_path / "ground_truth.jsonl", [_run("a", 100, 120)])
    _write(tmp_path / "engine_events.jsonl", [_heartbeat(90, flows=0), _heartbeat(200, flows=0)])

    result = score(tmp_path)

    assert result["scenarios"]["scan_syn"]["valid_runs"] == 0
    assert "capture not working" in result["runs"][0]["invalid_reason"]
    assert "WARNING" in to_markdown(result)


@pytest.mark.parametrize(
    ("code", "events", "reason"),
    [
        (1, [_heartbeat(90), _heartbeat(200)], "generator failed"),
        (0, [_heartbeat(140), _heartbeat(200)], "started after"),
        (0, [_heartbeat(90), _heartbeat(110)], "stopped before"),
    ],
)
def test_runs_that_cannot_be_judged(tmp_path: Path, code: int, events: list, reason: str) -> None:
    _write(tmp_path / "ground_truth.jsonl", [_run("a", 125, 140, code=code)])
    _write(tmp_path / "engine_events.jsonl", events)

    assert reason in score(tmp_path)["runs"][0]["invalid_reason"]


def test_normal_use_alerts_count_as_false_alarms(tmp_path: Path) -> None:
    normal = {
        "run_id": "n",
        "scenario": "normal_use",
        "expected_kind": None,
        "clock": "host",
        "start_epoch": 0,
        "end_epoch": 3600,
        "exit_code": 0,
    }
    _write(tmp_path / "ground_truth.jsonl", [normal])
    _write(tmp_path / "engine_events.jsonl", [_heartbeat(0), _alert(100), _heartbeat(3600)])

    result = score(tmp_path)

    assert result["unmatched_alerts"] == 1
    assert result["unmatched_alerts_per_hour"] == pytest.approx(1.0)


def test_beacon_run_is_scored_once_per_expected_kind(tmp_path: Path) -> None:
    beacon = {
        **_run("b", 100, 200),
        "scenario": "beacon_443",
        "expected_kinds": ["botnet_beacon", "periodic_beacon"],
        "source_ip": "192.168.56.1",
    }
    _write(tmp_path / "ground_truth.jsonl", [beacon])
    _write(
        tmp_path / "engine_events.jsonl",
        [_heartbeat(90), _alert(150, "periodic_beacon", "192.168.56.1"), _heartbeat(400)],
    )

    result = score(tmp_path)

    assert result["scenarios"]["beacon_443 [periodic_beacon]"]["detected"] == 1
    assert result["scenarios"]["beacon_443 [botnet_beacon]"]["detected"] == 0
    assert result["unmatched_alerts"] == 0


def test_alert_is_not_credited_to_an_earlier_back_to_back_run(tmp_path: Path) -> None:
    _write(tmp_path / "ground_truth.jsonl", [_run("a", 100, 110), _run("b", 113, 123)])
    _write(tmp_path / "engine_events.jsonl", [_heartbeat(90), _alert(118), _heartbeat(300)])

    runs = {run["run_id"]: run for run in score(tmp_path)["runs"]}

    assert runs["a"]["detected"] is False
    assert runs["b"]["detected"] is True


def _flow_record(epoch: float, start: float, packets: int, p2_threat: bool) -> dict:
    label = "too_short" if packets == 1 else "benign"
    return {
        "epoch": epoch,
        "flow": {
            "source_ip": "192.168.56.20",
            "destination_ip": "192.168.56.1",
            "source_port": 40000,
            "destination_port": 22,
            "packet_count": packets,
            "start_time": start,
            "end_reason": "timeout" if packets == 1 else "fin",
        },
        "detection": {"threat": False, "score": 0.0, "label": label},
        "comparison": {"features": {}, "detection": {"threat": p2_threat, "score": 1.0}},
    }


def test_flow_stats_count_p2_verdicts_and_their_delay(tmp_path: Path) -> None:
    run = {**_run("a", 100, 120), "destination_ip": "192.168.56.1"}
    _write(tmp_path / "ground_truth.jsonl", [run])
    _write(tmp_path / "engine_events.jsonl", [_heartbeat(90), _alert(102), _heartbeat(400)])
    _write(
        tmp_path / "flows.jsonl",
        [
            _flow_record(epoch=225, start=101, packets=1, p2_threat=False),
            _flow_record(epoch=230, start=105, packets=1, p2_threat=True),
            _flow_record(epoch=110, start=109, packets=2, p2_threat=False),
            _flow_record(epoch=300, start=250, packets=1, p2_threat=True),  # outside the run
        ],
    )

    result = score(tmp_path)
    stats = result["runs"][0]["flow_stats"]

    assert (stats["flows"], stats["one_packet_flows"], stats["model_scored"]) == (3, 2, 1)
    assert (stats["p2_threat_flows"], stats["p2_flows"]) == (1, 3)
    assert stats["p2_first_verdict_seconds"] == pytest.approx(130)
    assert stats["end_reasons"] == {"fin": 1, "timeout": 2}
    assert "P2 threat / flows" in to_markdown(result)


def test_beacon_sizes_and_testbed_guard() -> None:
    from beacon_sim import run_beacon
    from run_experiment import parse_size

    assert parse_size("default") == (0, None)
    assert parse_size("500:1000") == (500, 1000)
    with pytest.raises(SystemExit):
        run_beacon("8.8.8.8", 443, 1.0, 1, "x")


def test_scanner_refuses_targets_outside_the_testbed() -> None:
    require_testbed_target("192.168.56.1")
    for target in ("192.168.1.1", "8.8.8.8"):
        with pytest.raises(SystemExit):
            require_testbed_target(target)
