"""Tests for the Bot model detector and the repeated-flow (beacon) rule."""

from __future__ import annotations

import io
import json
from pathlib import Path

import numpy as np
import pytest

from home_net_monitor.app import DEFAULT_BOT_MODEL, load_bot_detection
from home_net_monitor.capture.packet import PacketInfo
from home_net_monitor.detection.bot_detector import BeaconDetector, BotModelDetector
from home_net_monitor.domain import Detection, NetworkFlow
from home_net_monitor.features.flow_features import FEATURE_NAMES, FlowFeatureExtractor
from home_net_monitor.service.events import JsonLineEventSink
from home_net_monitor.service.monitor import MonitoringService

PC, C2 = "192.168.56.1", "192.168.56.20"
SUSPICIOUS = Detection(threat=True, score=0.9, label="bot_suspect", details={"model": "m"})
BENIGN = Detection(threat=False, score=0.01, label="benign")


def flow(end: float, port: int = 443, src: str = PC) -> NetworkFlow:
    return NetworkFlow(src, C2, 50000, port, "TCP", 8, 400, start_time=end - 0.1, duration=0.1)


def test_beacon_alerts_on_fifth_suspicious_flow_to_same_service() -> None:
    detector = BeaconDetector(window_seconds=300, min_flows=5)

    alerts = [detector.observe(flow(10.0 * i), SUSPICIOUS) for i in range(1, 8)]

    assert alerts[:4] == [None] * 4
    assert alerts[4] is not None
    assert alerts[4]["kind"] == "botnet_beacon"
    assert alerts[4]["source_ip"] == PC
    assert alerts[4]["evidence"]["suspicious_flows"] == 5
    assert alerts[5:] == [None, None]  # cooldown


def test_beacon_ignores_benign_and_old_flows() -> None:
    detector = BeaconDetector(window_seconds=300, min_flows=5)
    for i in range(10):
        assert detector.observe(flow(float(i)), BENIGN) is None
    # Suspicious flows spread over more than 5 minutes never reach 5 in one window.
    assert not any(detector.observe(flow(100.0 * i), SUSPICIOUS) for i in range(10))


def test_port_scan_flows_do_not_look_like_a_beacon() -> None:
    detector = BeaconDetector()
    # One suspicious flow to each of many ports, as a scan would produce.
    assert not any(detector.observe(flow(i * 0.01, port=1000 + i), SUSPICIOUS) for i in range(50))


def test_beacon_alerts_again_after_cooldown() -> None:
    detector = BeaconDetector(window_seconds=300, min_flows=5, cooldown_seconds=300)
    first = [detector.observe(flow(10.0 * i), SUSPICIOUS) for i in range(1, 6)]
    later = [detector.observe(flow(400 + 10.0 * i), SUSPICIOUS) for i in range(1, 6)]
    assert sum(alert is not None for alert in first + later) == 2


class FakeModel:
    classes_ = np.array([0, 1])

    def predict_proba(self, matrix: np.ndarray) -> np.ndarray:
        bot = np.clip(matrix[:, 0] / 10, 0, 1)  # score from fwd_packets
        return np.column_stack([1 - bot, bot])


def bundle(**overrides: object) -> dict:
    data = {
        "schema_version": 1,
        "model": FakeModel(),
        "feature_names": list(FEATURE_NAMES),
        "threshold": 0.5,
    }
    return {**data, **overrides}


def test_model_detector_marks_flows_above_threshold() -> None:
    detector = BotModelDetector(bundle())
    low = {name: 0.0 for name in FEATURE_NAMES} | {"fwd_packets": 2.0}
    high = {name: 0.0 for name in FEATURE_NAMES} | {"fwd_packets": 9.0}

    results = detector.predict_many([low, high])

    assert [result.threat for result in results] == [False, True]
    assert results[1].label == "bot_suspect"
    assert results[1].score == pytest.approx(0.9)


def test_model_detector_rejects_unknown_schema_or_features() -> None:
    with pytest.raises(ValueError):
        BotModelDetector(bundle(schema_version=99))
    with pytest.raises(ValueError):
        BotModelDetector(bundle(feature_names=["destination_port"]))


def test_missing_model_file_disables_bot_detection(tmp_path: Path) -> None:
    detector, beacon, status = load_bot_detection(tmp_path / "missing.joblib")
    assert beacon is None
    assert status.startswith("disabled: model file not found")
    assert detector.predict_many([{}])[0].label == "not_evaluated"


def test_trained_model_loads_and_scores_a_flow() -> None:
    if not DEFAULT_BOT_MODEL.exists():
        pytest.skip("run python -m work.train_bot first")
    detector, beacon, status = load_bot_detection(DEFAULT_BOT_MODEL)
    assert beacon is not None and status.startswith("enabled")
    (result,) = detector.predict_many([FlowFeatureExtractor().extract(flow(5.0))])
    assert 0.0 <= result.score <= 1.0


class ConnectionsSource:
    """Five short HTTP-like connections from the PC to the same C2 port."""

    def __init__(self) -> None:
        self._packets = []
        for i in range(5):
            t, port = 1000.0 + 10 * i, 51000 + i
            for offset, outbound, flags, size in [
                (0.00, True, "S", 0),
                (0.01, False, "SA", 0),
                (0.02, True, "PA", 120),
                (0.03, False, "PA", 300),
                (0.04, True, "FA", 0),
                (0.05, False, "FA", 0),
            ]:
                if outbound:
                    packet = PacketInfo(t + offset, PC, C2, port, 443, "TCP", flags, size)
                else:
                    packet = PacketInfo(t + offset, C2, PC, 443, port, "TCP", flags, size)
                self._packets.append(packet)

    def start(self) -> None: ...

    def drain(self) -> list[PacketInfo]:
        packets, self._packets = self._packets, []
        return packets

    def status(self) -> str:
        return "ok"

    def error(self) -> None:
        return None

    def dropped(self) -> int:
        return 0

    def stop(self) -> None: ...


class AlwaysSuspicious:
    def predict_many(self, features: list) -> list[Detection]:
        return [SUSPICIOUS for _ in features]


def test_service_raises_one_beacon_alert_from_repeated_connections() -> None:
    stream = io.StringIO()
    service = MonitoringService(
        packet_source=ConnectionsSource(),
        feature_extractor=FlowFeatureExtractor(),
        detector=AlwaysSuspicious(),
        event_sink=JsonLineEventSink(stream),
        interval_seconds=0.01,
        beacon_detector=BeaconDetector(),
        startup_info={"bot_detection": "enabled (test)"},
    )

    service.run(once=True)

    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert events[0]["payload"]["bot_detection"] == "enabled (test)"
    alerts = [event for event in events if event["type"] == "threat.detected"]
    assert len(alerts) == 1
    assert alerts[0]["payload"]["kind"] == "botnet_beacon"
    assert alerts[0]["payload"]["destination_port"] == 443
    heartbeat = next(event for event in events if event["type"] == "monitoring.heartbeat")
    # Each connection gives a main flow (ended by the first FIN) and a one-packet
    # remainder (the server's FIN), which is counted but never scored.
    assert heartbeat["payload"]["flows_processed"] == 10
