from __future__ import annotations

from home_net_monitor.capture.base import EmptyPacketSource
from home_net_monitor.detection.detector import NoOpDetector
from home_net_monitor.features.extractor import BasicFeatureExtractor
from home_net_monitor.service.events import EventSink, JsonLineEventSink
from home_net_monitor.service.monitor import MonitoringService


def build_service(
    interval_seconds: float = 5.0,
    event_sink: EventSink | None = None,
) -> MonitoringService:
    """Build the service with safe placeholder adapters.

    Replace EmptyPacketSource and NoOpDetector when the capture backend and
    trained model have been selected.
    """
    return MonitoringService(
        packet_source=EmptyPacketSource(),
        feature_extractor=BasicFeatureExtractor(),
        detector=NoOpDetector(),
        event_sink=event_sink or JsonLineEventSink(),
        interval_seconds=interval_seconds,
    )
