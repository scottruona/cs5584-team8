from __future__ import annotations

import signal
import time
from dataclasses import asdict

from home_net_monitor.capture.base import PacketSource
from home_net_monitor.detection.detector import Detector
from home_net_monitor.features.extractor import FeatureExtractor
from home_net_monitor.service.events import EventSink


class MonitoringService:
    def __init__(
        self,
        packet_source: PacketSource,
        feature_extractor: FeatureExtractor,
        detector: Detector,
        event_sink: EventSink,
        interval_seconds: float,
    ) -> None:
        self._packet_source = packet_source
        self._feature_extractor = feature_extractor
        self._detector = detector
        self._event_sink = event_sink
        self._interval_seconds = interval_seconds
        self._running = False

    def run(self, once: bool = False) -> None:
        self._running = True
        self._install_signal_handlers()
        self._event_sink.emit("service.started", {"interval_seconds": self._interval_seconds})

        try:
            while self._running:
                self.run_cycle()
                if once:
                    break
                time.sleep(self._interval_seconds)
        finally:
            self._event_sink.emit("service.stopped", {})

    def run_cycle(self) -> None:
        flow_count = 0
        threat_count = 0

        for flow in self._packet_source.collect():
            flow_count += 1
            features = self._feature_extractor.extract(flow)
            detection = self._detector.predict(features)

            if detection.threat:
                threat_count += 1
                self._event_sink.emit(
                    "threat.detected",
                    {
                        "flow": asdict(flow),
                        "detection": asdict(detection),
                    },
                )

        self._event_sink.emit(
            "monitoring.heartbeat",
            {"flows_processed": flow_count, "threats_detected": threat_count},
        )

    def stop(self, *_: object) -> None:
        self._running = False

    def _install_signal_handlers(self) -> None:
        signal.signal(signal.SIGINT, self.stop)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, self.stop)

