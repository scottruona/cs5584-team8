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


def test_scanner_refuses_targets_outside_the_testbed() -> None:
    require_testbed_target("192.168.56.1")
    for target in ("192.168.1.1", "8.8.8.8"):
        with pytest.raises(SystemExit):
            require_testbed_target(target)
