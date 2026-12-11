"""Tests for running the old P2 model beside the engine (recorded, never alerted)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import numpy as np
import pytest

from home_net_monitor.app import build_service
from home_net_monitor.capture.packet import PacketInfo
from home_net_monitor.detection.comparison import DEFAULT_P2_MODEL, ComparisonModel
from home_net_monitor.domain import NetworkFlow
from home_net_monitor.service.events import JsonLineEventSink


class PortModel:
    """Fake P2 model: anything to port 22 is a threat."""

    classes_ = np.array([0, 1])

    def predict_proba(self, matrix: np.ndarray) -> np.ndarray:
        threat = (matrix[:, 3] == 22).astype(float)
        return np.column_stack([1 - threat, threat])


def bundle(**overrides: object) -> dict:
    data = {
        "schema_version": 2,
        "model": PortModel(),
        "feature_names": ["packet_count", "byte_count", "bytes_per_packet", "destination_port"],
        "threshold": 0.5,
    }
    return {**data, **overrides}


def test_comparison_model_uses_p2_features() -> None:
    model = ComparisonModel(bundle())
    flows = [
        NetworkFlow("a", "b", 1, 22, "TCP", 1, 0),
        NetworkFlow("a", "b", 1, 443, "TCP", 1, 0),
    ]
    vectors = [model.extractor.extract(flow) for flow in flows]
    assert [d.label for d in model.predict_many(vectors)] == ["p2_threat", "p2_benign"]


def test_comparison_model_rejects_other_schema() -> None:
    with pytest.raises(ValueError):
        ComparisonModel(bundle(schema_version=1))


def test_comparison_needs_flow_recording(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        build_service(record_dir=tmp_path, compare_model=DEFAULT_P2_MODEL, bot_model=None)


class ScanPackets:
    """Ten SYN probes from the VM to different ports, with no replies."""

    def __init__(self) -> None:
        self.packets = [
            PacketInfo(100 + i * 0.001, "192.168.56.20", "192.168.56.1", 40000, 1 + i, "TCP", "S")
            for i in range(10)
        ]

    def start(self) -> None: ...

    def drain(self) -> list[PacketInfo]:
        packets, self.packets = self.packets, []
        return packets

    def status(self) -> str:
        return "ok"

    def error(self) -> None:
        return None

    def dropped(self) -> int:
        return 0

    def stop(self) -> None: ...


def test_real_p2_model_is_recorded_but_never_alerts(tmp_path: Path) -> None:
    if not DEFAULT_P2_MODEL.exists():
        pytest.skip("P2 model file not available")
    stream = io.StringIO()
    service = build_service(
        interval_seconds=0.01,
        event_sink=JsonLineEventSink(stream),
        record_dir=tmp_path,
        record_flows=True,
        bot_model=None,
        compare_model=DEFAULT_P2_MODEL,
    )
    service._packet_source = ScanPackets()
    service.run(once=True)

    lines = (tmp_path / "flows.jsonl").read_text("utf-8").splitlines()
    records = [json.loads(line) for line in lines]
    assert len(records) == 10
    labels = {r["comparison"]["detection"]["label"] for r in records}
    assert labels <= {"p2_threat", "p2_benign"}
    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert events[0]["payload"]["comparison_model"] == DEFAULT_P2_MODEL.stem
    assert not [e for e in events if e["type"] == "threat.detected"]
