"""Tests for saving events and flows during experiments."""

from __future__ import annotations

import io
import json
from pathlib import Path

from home_net_monitor.capture.base import EmptyPacketSource
from home_net_monitor.capture.packet import PacketInfo
from home_net_monitor.detection.detector import NoOpDetector
from home_net_monitor.features.extractor import BasicFeatureExtractor
from home_net_monitor.service.events import JsonLineEventSink
from home_net_monitor.service.monitor import MonitoringService
from home_net_monitor.service.recorder import FlowRecorder, RecordingEventSink


class OneFlowSource(EmptyPacketSource):
    def __init__(self) -> None:
        self._packets = [
            PacketInfo(1.0, "192.168.56.20", "192.168.56.1", 40000, 80, "TCP", "S"),
            PacketInfo(1.1, "192.168.56.1", "192.168.56.20", 80, 40000, "TCP", "RA"),
        ]

    def drain(self) -> list[PacketInfo]:
        packets, self._packets = self._packets, []
        return packets


def _lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()]


def test_engine_records_events_and_flows_without_changing_stdout(tmp_path: Path) -> None:
    stdout = io.StringIO()
    sink = RecordingEventSink(JsonLineEventSink(stdout), tmp_path / "engine_events.jsonl")
    flows = FlowRecorder(tmp_path / "flows.jsonl")
    service = MonitoringService(
        OneFlowSource(), BasicFeatureExtractor(), NoOpDetector(), sink, 0.01, flows
    )

    service.run(once=True)
    sink.close()
    flows.close()

    recorded = _lines(tmp_path / "engine_events.jsonl")
    assert [event["type"] for event in recorded] == [
        "service.started",
        "monitoring.heartbeat",
        "service.stopped",
    ]
    assert all(event["epoch"] > 0 for event in recorded)
    assert len(stdout.getvalue().splitlines()) == 3

    flow_lines = _lines(tmp_path / "flows.jsonl")
    assert flow_lines[0]["flow"]["destination_port"] == 80
    assert flow_lines[0]["detection"]["label"] == "not_evaluated"
