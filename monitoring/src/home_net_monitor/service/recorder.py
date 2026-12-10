"""Saves events and per-flow verdicts to JSON-lines files for experiments."""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, TextIO

from home_net_monitor.domain import Detection, NetworkFlow
from home_net_monitor.features.extractor import FeatureVector
from home_net_monitor.service.events import EventSink, json_default


def _open_log(path: Path) -> TextIO:
    path.parent.mkdir(parents=True, exist_ok=True)
    return path.open("a", encoding="utf-8", buffering=1)


class RecordingEventSink:
    """Forward events to another sink and keep a timestamped copy on disk."""

    def __init__(self, inner: EventSink, path: Path) -> None:
        self._inner = inner
        self._stream = _open_log(path)

    def emit(self, event_type: str, payload: dict[str, Any]) -> None:
        self._inner.emit(event_type, payload)
        record = {"epoch": time.time(), "type": event_type, "payload": payload}
        self._stream.write(json.dumps(record, default=json_default) + "\n")

    def close(self) -> None:
        self._stream.close()


class FlowRecorder:
    """Save each flow's headers, features, and verdict. Packet contents are never included."""

    def __init__(self, path: Path) -> None:
        self._stream = _open_log(path)

    def record(
        self,
        flow: NetworkFlow,
        features: FeatureVector,
        detection: Detection,
        comparison: dict[str, Any] | None = None,
    ) -> None:
        line: dict[str, Any] = {
            "epoch": time.time(),
            "flow": asdict(flow),
            "features": features,
            "detection": asdict(detection),
        }
        if comparison is not None:
            # A reference model's verdict, kept for experiments; never an alert.
            line["comparison"] = {
                "features": comparison["features"],
                "detection": asdict(comparison["detection"]),
            }
        self._stream.write(json.dumps(line, default=json_default) + "\n")

    def close(self) -> None:
        self._stream.close()
