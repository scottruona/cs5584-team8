from __future__ import annotations

from pathlib import Path

from home_net_monitor.capture.base import EmptyPacketSource, PacketSource
from home_net_monitor.detection.bot_detector import BeaconDetector, BotModelDetector
from home_net_monitor.detection.comparison import ComparisonModel
from home_net_monitor.detection.detector import Detector, NoOpDetector
from home_net_monitor.detection.periodic_detector import PeriodicConnectionDetector
from home_net_monitor.features.flow_features import FlowFeatureExtractor
from home_net_monitor.service.events import EventSink, JsonLineEventSink
from home_net_monitor.service.monitor import MonitoringService
from home_net_monitor.service.recorder import FlowRecorder, RecordingEventSink

# monitoring/model_artifacts/, produced by: python -m work.train_bot
DEFAULT_BOT_MODEL = Path(__file__).resolve().parents[2] / "model_artifacts" / "bot_rf_v1.joblib"


def load_bot_detection(
    model_path: Path | None,
) -> tuple[Detector, BeaconDetector | None, str]:
    """Return the flow detector, the beacon rule, and a status line for startup.

    If the model cannot be used, the engine still runs with port scan detection only.
    """
    if model_path is None:
        return NoOpDetector(), None, "disabled"
    if not model_path.exists():
        return NoOpDetector(), None, f"disabled: model file not found ({model_path})"
    try:
        detector = BotModelDetector.load(model_path)
    except (ImportError, ValueError, KeyError) as error:
        return NoOpDetector(), None, f"disabled: {error}"
    return detector, BeaconDetector(), f"enabled ({detector.name})"


def build_service(
    interval_seconds: float = 5.0,
    event_sink: EventSink | None = None,
    record_dir: Path | None = None,
    record_flows: bool = False,
    iface: str | None = None,
    bot_model: Path | None = DEFAULT_BOT_MODEL,
    periodic: bool = True,
    compare_model: Path | None = None,
) -> MonitoringService:
    """Build the service.

    With iface set, packets are captured live from that interface; without it, nothing
    is captured. Port scans are detected by rule. Bot detection uses bot_model when it
    can be loaded; pass bot_model=None to turn it off.

    With record_dir set, events are also saved to engine_events.jsonl. record_flows also
    saves each flow's headers, features and verdict to flows.jsonl.

    periodic turns on the connection-timing beacon rule. compare_model (a P2 bundle
    from work.baseline) adds that model's verdict to each recorded flow for
    comparison; it needs record_flows and never raises alerts.
    """
    if compare_model is not None and not record_flows:
        raise ValueError("compare_model needs record_flows")
    packet_source: PacketSource = EmptyPacketSource()
    if iface is not None:
        from home_net_monitor.capture.live_source import LivePacketSource

        packet_source = LivePacketSource(iface)

    detector, beacon_detector, bot_status = load_bot_detection(bot_model)
    comparison = None
    if compare_model is not None:
        if not compare_model.exists():
            raise ValueError(f"comparison model not found: {compare_model}")
        comparison = ComparisonModel.load(compare_model)
    startup_info: dict[str, object] = {
        "bot_detection": bot_status,
        "periodic_detection": "enabled" if periodic else "disabled",
    }
    if comparison is not None:
        startup_info["comparison_model"] = comparison.name

    sink = event_sink or JsonLineEventSink()
    flow_recorder = None
    if record_dir is not None:
        sink = RecordingEventSink(sink, record_dir / "engine_events.jsonl")
        if record_flows:
            flow_recorder = FlowRecorder(record_dir / "flows.jsonl")
    return MonitoringService(
        packet_source=packet_source,
        feature_extractor=FlowFeatureExtractor(),
        detector=detector,
        event_sink=sink,
        interval_seconds=interval_seconds,
        flow_recorder=flow_recorder,
        beacon_detector=beacon_detector,
        periodic_detector=PeriodicConnectionDetector() if periodic else None,
        comparison_model=comparison,
        startup_info=startup_info,
    )
