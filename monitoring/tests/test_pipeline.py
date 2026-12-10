"""Tests for the monitoring service loop and its events."""

from __future__ import annotations

import io
import json
import threading

from home_net_monitor.app import build_service
from home_net_monitor.domain import NetworkFlow
from home_net_monitor.features.extractor import BasicFeatureExtractor
from home_net_monitor.service.events import JsonLineEventSink


def test_basic_feature_extractor() -> None:
    flow = NetworkFlow(
        source_ip="192.168.1.10",
        destination_ip="1.1.1.1",
        source_port=50000,
        destination_port=443,
        protocol="TCP",
        packet_count=4,
        byte_count=1000,
    )

    features = BasicFeatureExtractor().extract(flow)

    assert features["bytes_per_packet"] == 250.0
    assert features["destination_port"] == 443.0


def test_service_emits_lifecycle_and_heartbeat_events() -> None:
    stream = io.StringIO()
    service = build_service(
        interval_seconds=0.01,
        event_sink=JsonLineEventSink(stream),
    )

    service.run(once=True)

    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert [event["type"] for event in events] == [
        "service.started",
        "monitoring.heartbeat",
        "service.stopped",
    ]


def test_service_can_run_without_signal_handlers_in_worker_thread() -> None:
    service = build_service(event_sink=JsonLineEventSink(io.StringIO()))
    errors: list[ValueError] = []

    def run_service() -> None:
        try:
            service.run(once=True, install_signal_handlers=False)
        except ValueError as error:
            errors.append(error)

    worker = threading.Thread(target=run_service)
    worker.start()
    worker.join(timeout=2)

    assert not worker.is_alive()
    assert errors == []
