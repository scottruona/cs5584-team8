"""Bot detection: a per-flow ML score plus a repetition rule.

BotModelDetector scores each finished flow with the model trained by
work.train_bot and marks it suspicious above the stored threshold. One
suspicious flow is not an alert: BeaconDetector raises botnet_beacon only when
the same source connects to the same destination service repeatedly with
suspicious flows, which is how a bot checks in with its C2 server.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from home_net_monitor.domain import Detection, NetworkFlow
from home_net_monitor.features.extractor import FeatureVector
from home_net_monitor.features.flow_features import FEATURE_NAMES

SUPPORTED_SCHEMA_VERSION = 1

# (source IP, destination IP, destination port): beacons return to one service,
# while a port scan touches each port once and so never accumulates here.
BeaconKey = tuple[str, str, int]


class BotModelDetector:
    """Score flows with a trained bundle (model, feature_names, threshold)."""

    def __init__(self, bundle: dict[str, Any], name: str = "bot_model") -> None:
        if bundle.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
            raise ValueError(f"Unsupported model schema: {bundle.get('schema_version')}")
        names = tuple(bundle["feature_names"])
        unknown = set(names) - set(FEATURE_NAMES)
        if unknown:
            raise ValueError(f"Model uses unknown features: {sorted(unknown)}")
        self._model = bundle["model"]
        self._names = names
        self._threshold = float(bundle["threshold"])
        self._bot_column = list(self._model.classes_).index(1)
        self.name = name

    @classmethod
    def load(cls, path: Path) -> BotModelDetector:
        """Load a bundle written by work.train_bot. Only load files you produced:
        joblib files can run code when loaded."""
        import joblib

        return cls(joblib.load(path), name=path.stem)

    @property
    def threshold(self) -> float:
        return self._threshold

    def predict(self, features: FeatureVector) -> Detection:
        return self.predict_many([features])[0]

    def predict_many(self, features: Sequence[FeatureVector]) -> list[Detection]:
        if not features:
            return []
        import numpy as np

        matrix = np.array([[vector[name] for name in self._names] for vector in features])
        scores = self._model.predict_proba(matrix)[:, self._bot_column]
        return [
            Detection(
                threat=bool(score > self._threshold),
                score=float(score),
                label="bot_suspect" if score > self._threshold else "benign",
                details={"model": self.name, "threshold": self._threshold},
            )
            for score in scores
        ]


class BeaconDetector:
    """Alert when one source makes min_flows suspicious connections to the same
    destination service within window_seconds; then stay quiet for that key for
    cooldown_seconds."""

    def __init__(
        self,
        window_seconds: float = 300.0,
        min_flows: int = 5,
        cooldown_seconds: float = 300.0,
    ) -> None:
        self._window = window_seconds
        self._min_flows = min_flows
        self._cooldown = cooldown_seconds
        self._suspicious: dict[BeaconKey, deque[tuple[float, float]]] = {}
        self._last_alert: dict[BeaconKey, float] = {}

    def observe(self, flow: NetworkFlow, detection: Detection) -> dict[str, Any] | None:
        """Return an alert payload when this flow completes a beacon pattern."""
        if not detection.threat:
            return None
        key = (flow.source_ip, flow.destination_ip, flow.destination_port)
        end_time = flow.start_time + flow.duration
        recent = self._suspicious.setdefault(key, deque())
        recent.append((end_time, detection.score))
        while recent and recent[0][0] < end_time - self._window:
            recent.popleft()

        if len(recent) < self._min_flows:
            return None
        last = self._last_alert.get(key)
        if last is not None and end_time - last < self._cooldown:
            return None
        self._last_alert[key] = end_time
        count = len(recent)
        return {
            "kind": "botnet_beacon",
            "source_ip": flow.source_ip,
            "destination_ip": flow.destination_ip,
            "destination_port": flow.destination_port,
            "summary": (
                f"{flow.source_ip} made {count} suspicious connections to "
                f"{flow.destination_ip}:{flow.destination_port} within "
                f"{self._window / 60:.0f} minutes"
            ),
            "evidence": {
                "suspicious_flows": count,
                "window_seconds": self._window,
                "flow_threshold": self._min_flows,
                "mean_score": sum(score for _, score in recent) / count,
                "first_flow_time": recent[0][0],
                "detected_time": end_time,
                "model": detection.details.get("model"),
            },
        }

    def expire(self, now: float) -> None:
        """Forget old suspicious flows and cooldowns so memory stays bounded."""
        for key, recent in list(self._suspicious.items()):
            while recent and recent[0][0] < now - self._window:
                recent.popleft()
            if not recent:
                del self._suspicious[key]
        for key, last in list(self._last_alert.items()):
            if now - last >= self._cooldown:
                del self._last_alert[key]
