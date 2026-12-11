"""The engine's main loop: feeds packets to the detectors and emits events."""

from __future__ import annotations

import signal
import time
from collections.abc import Callable

from home_net_monitor.capture.base import PacketSource
from home_net_monitor.capture.flow_table import FlowTable
from home_net_monitor.detection.bot_detector import BeaconDetector
from home_net_monitor.detection.comparison import ComparisonModel
from home_net_monitor.detection.detector import Detector
from home_net_monitor.detection.periodic_detector import PeriodicConnectionDetector
from home_net_monitor.detection.scan_detector import ScanDetector
from home_net_monitor.domain import Detection, NetworkFlow
from home_net_monitor.features.extractor import FeatureExtractor
from home_net_monitor.service.events import EventSink
from home_net_monitor.service.recorder import FlowRecorder

TOO_SHORT = Detection(threat=False, score=0.0, label="too_short")


class MonitoringService:
    """Process captured packets every poll_seconds; emit a heartbeat every interval_seconds.

    - Each packet goes straight to the port-scan and periodic rules, and into the flow table.
    - Finished flows are scored by the Bot model in one batch; repeated suspicious
      flows to one service raise botnet_beacon.
    - Heartbeat counters (packets, flows, threats) cover the last interval only.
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
        beacon_detector: BeaconDetector | None = None,
        periodic_detector: PeriodicConnectionDetector | None = None,
        comparison_model: ComparisonModel | None = None,
        startup_info: dict[str, object] | None = None,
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
        self._beacon_detector = beacon_detector
        self._periodic_detector = periodic_detector
        self._comparison_model = comparison_model
        self._startup_info = startup_info or {}
        self._poll_seconds = min(poll_seconds, interval_seconds)
        self._clock = clock
        self._running = False
        self._capture_error_reported = False
        self._reset_counters()

    def run(self, once: bool = False, install_signal_handlers: bool = True) -> None:
        self._running = True
        if install_signal_handlers:
            self._install_signal_handlers()
        self._packet_source.start()
        self._event_sink.emit(
            "service.started", {"interval_seconds": self._interval_seconds, **self._startup_info}
        )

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
        finished = []
        for packet in self._packet_source.drain():
            self._packets += 1
            alert = self._scan_detector.observe(packet)
            if alert is not None:
                self._threats += 1
                self._event_sink.emit("threat.detected", alert)
            if self._periodic_detector is not None:
                alert = self._periodic_detector.observe(packet)
                if alert is not None:
                    self._threats += 1
                    self._event_sink.emit("threat.detected", alert)
            finished += self._flow_table.add(packet)

        now = self._clock()
        finished += self._flow_table.flush() if final else self._flow_table.expire(now)
        self._handle_flows(finished)
        self._scan_detector.expire(now)
        if self._beacon_detector is not None:
            self._beacon_detector.expire(now)
        if self._periodic_detector is not None:
            self._periodic_detector.expire(now)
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

    def _handle_flows(self, flows: list[NetworkFlow]) -> None:
        if not flows:
            return
        # Score in flow-end order so the beacon window sees time moving forward.
        flows.sort(key=lambda flow: flow.start_time + flow.duration)
        features = [self._feature_extractor.extract(flow) for flow in flows]
        # CICFlowMeter never wrote single-packet flows, so the model has not seen
        # them; they are counted and recorded but not scored.
        scored = [i for i, flow in enumerate(flows) if flow.packet_count > 1]
        detections = [TOO_SHORT] * len(flows)
        for i, detection in zip(
            scored, self._detector.predict_many([features[i] for i in scored]), strict=True
        ):
            detections[i] = detection
        comparisons = self._compare(flows)
        for flow, vector, detection, comparison in zip(
            flows, features, detections, comparisons, strict=True
        ):
            self._flows += 1
            if self._flow_recorder is not None:
                self._flow_recorder.record(flow, vector, detection, comparison)
            if self._beacon_detector is None:
                continue
            alert = self._beacon_detector.observe(flow, detection)
            if alert is not None:
                self._threats += 1
                self._event_sink.emit("threat.detected", alert)

    def _compare(self, flows: list[NetworkFlow]) -> list[dict[str, object] | None]:
        """P2 model verdict per flow, recorded only. One-packet flows are included,
        as the original P2 plan would have done."""
        if self._comparison_model is None or self._flow_recorder is None:
            return [None] * len(flows)
        model = self._comparison_model
        vectors = [model.extractor.extract(flow) for flow in flows]
        return [
            {"features": vector, "detection": detection}
            for vector, detection in zip(vectors, model.predict_many(vectors), strict=True)
        ]

    def _report_capture_error(self) -> None:
        """Emit capture.error once if the capture thread has died."""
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
