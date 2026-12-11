"""Tests for the Bot model training helpers (padding, features, threshold)."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

pytest.importorskip("sklearn")

from work.train_bot import (
    TrainingConfig,
    feature_matrix,
    rate,
    remove_max_padding,
    threshold_for,
)


def frame(rows: list[tuple[int, int, int, int]]) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "Total Fwd Packets": fwd_packets,
                "Total Backward Packets": bwd_packets,
                "Total Length of Fwd Packets": fwd_bytes,
                "Total Length of Bwd Packets": bwd_bytes,
                "Flow Duration": 1_000,
                "Flow IAT Mean": 100,
                "Flow IAT Max": 200,
                "Label": "BENIGN",
            }
            for fwd_packets, bwd_packets, fwd_bytes, bwd_bytes in rows
        ]
    )


def test_remove_max_padding_subtracts_six_bytes_per_packet() -> None:
    result = remove_max_padding(frame([(5, 3, 120, 10)]))
    assert result["Total Length of Fwd Packets"].tolist() == [90]
    assert result["Total Length of Bwd Packets"].tolist() == [0]


def test_feature_matrix_can_drop_byte_features() -> None:
    names = TrainingConfig(drop_byte_features=True).feature_names
    matrix = feature_matrix(frame([(5, 3, 120, 350)]), names)
    assert matrix.shape == (1, 7)
    assert "fwd_bytes" not in names


def test_threshold_flags_at_most_the_target_share_of_benign() -> None:
    benign = np.linspace(0, 1, 1000)
    threshold = threshold_for(benign, 0.005)
    assert rate(benign, threshold) <= 0.005
