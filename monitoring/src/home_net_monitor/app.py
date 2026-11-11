from __future__ import annotations

from pathlib import Path

from home_net_monitor.capture.base import EmptyPacketSource, PacketSource
from home_net_monitor.detection.detector import NoOpDetector
from home_net_monitor.features.extractor import BasicFeatureExtractor
from home_net_monitor.service.events import EventSink, JsonLineEventSink
from home_net_monitor.service.monitor import MonitoringService
from home_net_monitor.service.recorder import FlowRecorder, RecordingEventSink


def build_service(
    interval_seconds: float = 5.0,
    event_sink: EventSink | None = None,
    record_dir: Path | None = None,
    record_flows: bool = False,
    iface: str | None = None,
) -> MonitoringService:
    """Build the service.

    With iface set, packets are captured live from that interface; without it, nothing
    is captured. Port scans are detected by rule. The flow detector is still
    NoOpDetector until the Bot model is integrated.

    With record_dir set, events are also saved to engine_events.jsonl. record_flows also
    saves each flow's headers and verdict to flows.jsonl.
    """
    packet_source: PacketSource = EmptyPacketSource()
    if iface is not None:
        from home_net_monitor.capture.live_source import LivePacketSource

        packet_source = LivePacketSource(iface)

    sink = event_sink or JsonLineEventSink()
    flow_recorder = None
    if record_dir is not None:
        sink = RecordingEventSink(sink, record_dir / "engine_events.jsonl")
        if record_flows:
            flow_recorder = FlowRecorder(record_dir / "flows.jsonl")
    return MonitoringService(
        packet_source=packet_source,
        feature_extractor=BasicFeatureExtractor(),
        detector=NoOpDetector(),
        event_sink=sink,
        interval_seconds=interval_seconds,
        flow_recorder=flow_recorder,
    )
