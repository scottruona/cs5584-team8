from __future__ import annotations

from typing import Protocol

from home_net_monitor.domain import Detection
from home_net_monitor.features.extractor import FeatureVector


class Detector(Protocol):
    def predict(self, features: FeatureVector) -> Detection: ...


class NoOpDetector:
    """Placeholder detector used until a trained model is integrated."""

    def predict(self, features: FeatureVector) -> Detection:
        return Detection(threat=False, score=0.0, label="not_evaluated")

