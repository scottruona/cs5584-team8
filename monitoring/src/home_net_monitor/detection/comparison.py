"""Record what the P2 baseline model would have said about each flow.

The P2 model (work.baseline, four features including destination_port) was the
original plan for live detection. It is kept only for comparison: its verdict is
written next to each recorded flow and never raises an alert, so experiments can
show how it behaves on real traffic beside the rules that replaced it.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from home_net_monitor.domain import Detection
from home_net_monitor.features.extractor import BasicFeatureExtractor, FeatureVector

SUPPORTED_SCHEMA_VERSION = 2
DEFAULT_P2_MODEL = (
    Path(__file__).resolve().parents[3]
    / "model_artifacts"
    / "cicids2017_home_pc_decision_tree.joblib"
)


class ComparisonModel:
    """Score flows with a work.baseline bundle; the result is recorded, not alerted."""

    def __init__(self, bundle: dict[str, Any], name: str = "p2_model") -> None:
        if bundle.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
            raise ValueError(f"Unsupported comparison model schema: {bundle.get('schema_version')}")
        self._model = bundle["model"]
        self._names = tuple(bundle["feature_names"])
        self._threshold = float(bundle["threshold"])
        self._threat_column = list(self._model.classes_).index(1)
        fitted = getattr(self._model, "feature_names_in_", None)
        if fitted is not None and tuple(fitted) != self._names:
            raise ValueError(f"Model columns {list(fitted)} differ from {list(self._names)}")
        self.extractor = BasicFeatureExtractor()
        self.name = name

    @classmethod
    def load(cls, path: Path) -> ComparisonModel:
        """Only load files you produced: joblib files can run code when loaded."""
        import joblib

        return cls(joblib.load(path), name=path.stem)

    def predict_many(self, features: Sequence[FeatureVector]) -> list[Detection]:
        if not features:
            return []
        import warnings

        import numpy as np

        matrix = np.array([[vector[name] for name in self._names] for vector in features])
        with warnings.catch_warnings():
            # The model was fitted on a DataFrame; the column order was checked in __init__.
            warnings.filterwarnings("ignore", message="X does not have valid feature names")
            scores = self._model.predict_proba(matrix)[:, self._threat_column]
        return [
            Detection(
                threat=bool(score >= self._threshold),
                score=float(score),
                label="p2_threat" if score >= self._threshold else "p2_benign",
                details={"model": self.name},
            )
            for score in scores
        ]
