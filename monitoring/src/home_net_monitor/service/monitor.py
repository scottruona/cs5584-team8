from __future__ import annotations

import signal
import time
from collections.abc import Callable
from dataclasses import asdict

from home_net_monitor.capture.base import PacketSource
from home_net_monitor.capture.flow_table import FlowTable
from home_net_monitor.detection.detector import Detector
from home_net_monitor.detection.scan_detector import ScanDetector
from home_net_monitor.domain import NetworkFlow
from home_net_monitor.features.extractor import FeatureExtractor
from home_net_monitor.service.events import EventSink
from home_net_monitor.service.recorder import FlowRecorder


class MonitoringService:
    """Process captured packets every poll_seconds and report every interval_seconds.

    Each packet goes to the scan detector immediately (no waiting for the flow to
    end) and to the flow table. Finished flows go to the feature extractor and the
    flow detector.
    """

    def __init__(
        self,
        packet_source: PacketSource,
        feature_extractor: FeatureExtractor,
        detector: Detector,
        event_sink: EventSink,
        interval_seconds: float,
        flow_recorder: FlowRecorder | None = None,
        flow_table: FlowTable | None = None,
        scan_detector: ScanDetector | None = None,
        poll_seconds: float = 0.5,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._packet_source = packet_source
        self._feature_extractor = feature_extractor
        self._detector = detector
        self._event_sink = event_sink
        self._interval_seconds = interval_seconds
        self._flow_recorder = flow_recorder
        self._flow_table = flow_table or FlowTable()
        self._scan_detector = scan_detector or ScanDetector()
        self._poll_seconds = min(poll_seconds, interval_seconds)
        self._clock = clock
        self._running = False
        self._capture_error_reported = False
        self._reset_counters()

    def run(self, once: bool = False) -> None:
        self._running = True
        self._install_signal_handlers()
        self._packet_source.start()
        self._event_sink.emit("service.started", {"interval_seconds": self._interval_seconds})

        try:
            next_heartbeat = self._clock() + self._interval_seconds
            while self._running and not once:
                self.process_pending()
                if self._clock() >= next_heartbeat:
                    self.emit_heartbeat()
                    next_heartbeat += self._interval_seconds
                time.sleep(self._poll_seconds)
        finally:
            self._packet_source.stop()
            self.process_pending(final=True)
            self.emit_heartbeat()
            self._event_sink.emit("service.stopped", {})

    def process_pending(self, final: bool = False) -> None:
        """Handle packets captured since the last call and end finished flows."""
        for packet in self._packet_source.drain():
            self._packets += 1
            alert = self._scan_detector.observe(packet)
            if alert is not None:
                self._threats += 1
                self._event_sink.emit("threat.detected", alert)
            for flow in self._flow_table.add(packet):
                self._handle_flow(flow)

        now = self._clock()
        finished = self._flow_table.flush() if final else self._flow_table.expire(now)
        for flow in finished:
            self._handle_flow(flow)
        self._scan_detector.expire(now)
        self._report_capture_error()

    def emit_heartbeat(self) -> None:
        self._event_sink.emit(
            "monitoring.heartbeat",
            {
                "capture_status": self._packet_source.status(),
                "packets_seen": self._packets,
                "packets_dropped": self._packet_source.dropped(),
                "flows_processed": self._flows,
                "active_flows": len(self._flow_table),
                "threats_detected": self._threats,
            },
        )
        self._reset_counters()

    def _handle_flow(self, flow: NetworkFlow) -> None:
        self._flows += 1
        features = self._feature_extractor.extract(flow)
        detection = self._detector.predict(features)
        if self._flow_recorder is not None:
            self._flow_recorder.record(flow, features, detection)
        if detection.threat:
            self._threats += 1
            self._event_sink.emit(
                "threat.detected",
                {
                    "kind": detection.label,
                    "source_ip": flow.source_ip,
                    "destination_ip": flow.destination_ip,
                    "flow": asdict(flow),
                    "detection": asdict(detection),
                },
            )

    def _report_capture_error(self) -> None:
        if self._capture_error_reported or self._packet_source.status() != "error":
            return
        self._capture_error_reported = True
        self._event_sink.emit(
            "capture.error",
            {"message": self._packet_source.error() or "capture stopped unexpectedly"},
        )

    def _reset_counters(self) -> None:
        self._packets = 0
        self._flows = 0
        self._threats = 0

    def stop(self, *_: object) -> None:
        self._running = False

    def _install_signal_handlers(self) -> None:
        signal.signal(signal.SIGINT, self.stop)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, self.stop)
        if hasattr(signal, "SIGBREAK"):
            signal.signal(signal.SIGBREAK, self.stop)
