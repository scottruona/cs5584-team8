"""Interface for flow-scoring models, plus a placeholder used when no model is loaded."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from home_net_monitor.domain import Detection
from home_net_monitor.features.extractor import FeatureVector


class Detector(Protocol):
    """Scores finished flows. The service passes all flows that ended in one cycle
    at once, so a model can score them in a single batch."""

    def predict_many(self, features: Sequence[FeatureVector]) -> list[Detection]: ...


class NoOpDetector:
    """Used when no trained model is available: every flow is left unevaluated."""

    def predict(self, features: FeatureVector) -> Detection:
        return Detection(threat=False, score=0.0, label="not_evaluated")

    def predict_many(self, features: Sequence[FeatureVector]) -> list[Detection]:
        return [self.predict(vector) for vector in features]
