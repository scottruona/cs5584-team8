"""Tests for the P2 training code (work.baseline)."""

from __future__ import annotations

import pandas as pd
import pytest
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier

from work.baseline import (
    FEATURE_NAMES,
    TrainingConfig,
    build_classifier,
    build_deployable_features,
)


def test_build_deployable_features_matches_live_feature_names() -> None:
    raw = pd.DataFrame(
        {
            "Destination Port": [443],
            "Total Fwd Packets": [3],
            "Total Backward Packets": [1],
            "Total Length of Fwd Packets": [600],
            "Total Length of Bwd Packets": [400],
            "Label": ["BENIGN"],
        }
    )

    features = build_deployable_features(raw)

    assert tuple(features.columns) == FEATURE_NAMES
    assert features.iloc[0].to_dict() == {
        "packet_count": 4.0,
        "byte_count": 1000.0,
        "bytes_per_packet": 250.0,
        "destination_port": 443.0,
    }


@pytest.mark.parametrize(
    ("algorithm", "expected_type"),
    [
        ("hist_gradient_boosting", HistGradientBoostingClassifier),
        ("random_forest", RandomForestClassifier),
        ("decision_tree", DecisionTreeClassifier),
    ],
)
def test_build_classifier_supports_each_algorithm(
    algorithm: str,
    expected_type: type,
) -> None:
    config = TrainingConfig(
        algorithm=algorithm,
        dataset_dir="datasets",
        model_out="model.joblib",
        report_out="report.json",
        max_per_scenario=100,
        max_iterations=10,
        n_estimators=10,
        max_depth=None,
        min_samples_leaf=1,
        test_size=0.2,
        random_state=42,
        chunk_size=100,
    )

    assert isinstance(build_classifier(config), expected_type)
