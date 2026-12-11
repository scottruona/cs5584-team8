"""Train the engine's Bot model (random forest on CICIDS2017 benign vs. Bot flows).

Choices, each to avoid the P2 model's mistakes (see work.audit_p2):
- Split by time, not at random: benign training rows from Monday; benign validation and
  test rows from Friday; Bot rows cut into 5 blocks in capture order, each held out once.
  A random split put near-copies of the same flow in training and test.
- 10 shared features (features/flow_features.py), the same code as the live engine.
  No destination port and no TCP flags.
- Threshold set so only 0.5% of benign validation flows are flagged, because false
  alarms matter most to a home user.
- Test sets are re-scored with the CSV's Ethernet padding removed (up to 6 bytes per
  packet), the worst case for the live engine, which never sees padding.

Usage (from monitoring/src): python -m work.train_bot
  -> model_artifacts/<name>.joblib and reports/<name>.json
"""

from __future__ import annotations

import argparse
import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from home_net_monitor.features.flow_features import (
    CSV_COLUMNS,
    FEATURE_NAMES,
    TINY_PAYLOAD_BYTES,
    features_from_csv_row,
)

MONDAY = "Monday-WorkingHours.pcap_ISCX.csv"
FRIDAY_MORNING = "Friday-WorkingHours-Morning.pcap_ISCX.csv"
BYTE_FEATURES = ("fwd_bytes", "bwd_bytes", "bytes_per_packet")
SCHEMA_VERSION = 1


@dataclass(frozen=True)
class TrainingConfig:
    monday_rows: int = 200_000
    validation_rows: int = 50_000
    test_rows: int = 100_000
    folds: int = 5
    false_positive_target: float = 0.005
    n_estimators: int = 100
    max_depth: int = 16
    min_samples_leaf: int = 2
    drop_byte_features: bool = False
    random_state: int = 42

    @property
    def feature_names(self) -> tuple[str, ...]:
        if self.drop_byte_features:
            return tuple(name for name in FEATURE_NAMES if name not in BYTE_FEATURES)
        return FEATURE_NAMES


def load_rows(path: Path, labels: set[str]) -> pd.DataFrame:
    """Read the columns needed for the shared features, keeping file (time) order."""
    wanted = set(CSV_COLUMNS.values()) | {"Label"}
    frame = pd.read_csv(path, usecols=lambda column: str(column).strip() in wanted)
    frame.columns = [str(column).strip() for column in frame.columns]
    frame["Label"] = frame["Label"].astype(str).str.strip()
    frame = frame[frame["Label"].isin(labels)]
    numeric = frame[list(CSV_COLUMNS.values())].apply(pd.to_numeric, errors="coerce")
    keep = np.isfinite(numeric.to_numpy(dtype=float)).all(axis=1)
    return frame[keep].reset_index(drop=True)


def remove_max_padding(frame: pd.DataFrame) -> pd.DataFrame:
    """Subtract the most padding CICFlowMeter could have added (6 bytes per packet)."""
    result = frame.copy()
    for packets, size in (
        ("Total Fwd Packets", "Total Length of Fwd Packets"),
        ("Total Backward Packets", "Total Length of Bwd Packets"),
    ):
        result[size] = (result[size] - TINY_PAYLOAD_BYTES * result[packets]).clip(lower=0)
    return result


def feature_matrix(frame: pd.DataFrame, names: tuple[str, ...]) -> np.ndarray:
    rows = frame[list(CSV_COLUMNS.values())].to_dict("records")
    vectors = (features_from_csv_row(row) for row in rows)
    return np.array([[vector[name] for name in names] for vector in vectors], dtype=float)


def build_model(config: TrainingConfig) -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=config.n_estimators,
        max_depth=config.max_depth,
        min_samples_leaf=config.min_samples_leaf,
        n_jobs=-1,
        random_state=config.random_state,
    )


def bot_scores(model: Any, features: np.ndarray) -> np.ndarray:
    """Scores on one thread, as the engine does. Parallel scoring adds the tree votes in a
    varying order; the last-bit differences flip flows tied at the threshold between runs."""
    jobs = getattr(model, "n_jobs", None)
    if jobs is not None:
        model.n_jobs = 1
    try:
        return model.predict_proba(features)[:, list(model.classes_).index(1)]
    finally:
        if jobs is not None:
            model.n_jobs = jobs


def threshold_for(benign_scores: np.ndarray, false_positive_target: float) -> float:
    """Smallest score that flags at most the target share of benign flows."""
    return float(np.quantile(benign_scores, 1.0 - false_positive_target, method="higher"))


def rate(scores: np.ndarray, threshold: float) -> float:
    return float(np.mean(scores > threshold)) if len(scores) else 0.0


@dataclass(frozen=True)
class Splits:
    benign_train: pd.DataFrame
    benign_validation: pd.DataFrame
    benign_test: pd.DataFrame
    bot: pd.DataFrame


def make_splits(dataset_dir: Path, config: TrainingConfig) -> Splits:
    monday = load_rows(dataset_dir / MONDAY, {"BENIGN"})
    friday = load_rows(dataset_dir / FRIDAY_MORNING, {"BENIGN", "Bot"})
    rng = np.random.default_rng(config.random_state)

    train_index = rng.choice(len(monday), min(config.monday_rows, len(monday)), replace=False)
    friday_benign = friday[friday["Label"] == "BENIGN"]
    order = rng.permutation(len(friday_benign))
    validation = friday_benign.iloc[order[: config.validation_rows]]
    test = friday_benign.iloc[
        order[config.validation_rows : config.validation_rows + config.test_rows]
    ]
    return Splits(
        benign_train=monday.iloc[np.sort(train_index)],
        benign_validation=validation,
        benign_test=test,
        bot=friday[friday["Label"] == "Bot"].reset_index(drop=True),
    )


ModelBuilder = Callable[[TrainingConfig], Any]


def _fit(
    config: TrainingConfig,
    benign: np.ndarray,
    bot: np.ndarray,
    build: ModelBuilder = build_model,
) -> Any:
    model = build(config)
    features = np.vstack([benign, bot])
    labels = np.concatenate([np.zeros(len(benign), dtype=int), np.ones(len(bot), dtype=int)])
    model.fit(features, labels)
    return model


def cross_validate(
    splits: Splits, config: TrainingConfig, build: ModelBuilder = build_model
) -> list[dict[str, Any]]:
    """Holds out each time block of Bot rows in turn. `build` makes the model (default:
    the engine's forest; work.compare_bot_models passes a single tree)."""
    names = config.feature_names
    benign_train = feature_matrix(splits.benign_train, names)
    validation = feature_matrix(splits.benign_validation, names)
    test = feature_matrix(splits.benign_test, names)
    test_depadded = feature_matrix(remove_max_padding(splits.benign_test), names)
    bot_all = feature_matrix(splits.bot, names)
    bot_depadded = feature_matrix(remove_max_padding(splits.bot), names)
    blocks = np.array_split(np.arange(len(splits.bot)), config.folds)

    folds = []
    for index, held_out in enumerate(blocks):
        train_bot = np.setdiff1d(np.arange(len(splits.bot)), held_out)
        model = _fit(config, benign_train, bot_all[train_bot], build)
        validation_scores = bot_scores(model, validation)
        threshold = threshold_for(validation_scores, config.false_positive_target)
        folds.append(
            {
                "fold": index + 1,
                "bot_rows_held_out": len(held_out),
                "threshold": threshold,
                "distinct_validation_scores": len(np.unique(validation_scores)),
                "bot_detection": rate(bot_scores(model, bot_all[held_out]), threshold),
                "false_positive_rate": rate(bot_scores(model, test), threshold),
                "depadded_bot_detection": rate(
                    bot_scores(model, bot_depadded[held_out]), threshold
                ),
                "depadded_false_positive_rate": rate(bot_scores(model, test_depadded), threshold),
            }
        )
        print(
            f"fold {index + 1}: Bot {folds[-1]['bot_detection']:.1%} "
            f"FPR {folds[-1]['false_positive_rate']:.2%} | worst-case padding removed: "
            f"Bot {folds[-1]['depadded_bot_detection']:.1%} "
            f"FPR {folds[-1]['depadded_false_positive_rate']:.2%}",
            flush=True,
        )
    return folds


def summarize(folds: list[dict[str, Any]]) -> dict[str, float]:
    keys = (
        "bot_detection",
        "false_positive_rate",
        "depadded_bot_detection",
        "depadded_false_positive_rate",
    )
    summary: dict[str, float] = {}
    for key in keys:
        values = [fold[key] for fold in folds]
        summary[f"{key}_mean"] = float(np.mean(values))
        summary[f"{key}_min"] = float(np.min(values))
        summary[f"{key}_max"] = float(np.max(values))
    return summary


def train_final(splits: Splits, config: TrainingConfig) -> tuple[RandomForestClassifier, float]:
    names = config.feature_names
    model = _fit(
        config, feature_matrix(splits.benign_train, names), feature_matrix(splits.bot, names)
    )
    validation = feature_matrix(splits.benign_validation, names)
    threshold = threshold_for(bot_scores(model, validation), config.false_positive_target)
    model.n_jobs = 1  # The engine scores one flow at a time; threads only add overhead.
    return model, threshold


def single_flow_latency_ms(model: RandomForestClassifier, sample: np.ndarray) -> float:
    rows = sample[: min(200, len(sample))]
    start = time.perf_counter()
    for row in rows:
        model.predict_proba(row.reshape(1, -1))
    return (time.perf_counter() - start) / len(rows) * 1000


def parse_args() -> argparse.Namespace:
    root = Path(__file__).resolve().parents[2]
    defaults = TrainingConfig()
    parser = argparse.ArgumentParser(description="Train the Bot flow model for the engine.")
    parser.add_argument("--dataset-dir", type=Path, default=root / "datasets",
                        help="folder with the CICIDS2017 per-day CSVs (Monday, Friday)")
    parser.add_argument("--name", default="bot_rf_v1",
                        help="output file name, without extension (default: bot_rf_v1)")
    parser.add_argument("--monday-rows", type=int, default=defaults.monday_rows,
                        help="benign Monday rows sampled for training")
    parser.add_argument("--validation-rows", type=int, default=defaults.validation_rows,
                        help="benign Friday rows used only to set the threshold")
    parser.add_argument("--test-rows", type=int, default=defaults.test_rows,
                        help="benign Friday rows used to measure the false-positive rate")
    parser.add_argument("--folds", type=int, default=defaults.folds,
                        help="number of time blocks the Bot rows are cut into")
    parser.add_argument(
        "--false-positive-target", type=float, default=defaults.false_positive_target,
        help="share of benign validation flows allowed above the threshold (0.005 = 0.5%%)",
    )
    parser.add_argument(
        "--drop-byte-features",
        action="store_true",
        help="Train without fwd_bytes, bwd_bytes and bytes_per_packet",
    )
    parser.add_argument("--random-state", type=int, default=defaults.random_state,
                        help="seed for sampling and the forest")
    args = parser.parse_args()
    args.model_out = root / "model_artifacts" / f"{args.name}.joblib"
    args.report_out = root / "reports" / f"{args.name}.json"
    return args


def main() -> None:
    args = parse_args()
    config = TrainingConfig(
        monday_rows=args.monday_rows,
        validation_rows=args.validation_rows,
        test_rows=args.test_rows,
        folds=args.folds,
        false_positive_target=args.false_positive_target,
        drop_byte_features=args.drop_byte_features,
        random_state=args.random_state,
    )
    started = time.perf_counter()
    splits = make_splits(args.dataset_dir, config)
    print(
        f"rows: Monday benign {len(splits.benign_train):,}, "
        f"Friday benign validation {len(splits.benign_validation):,} / "
        f"test {len(splits.benign_test):,}, Bot {len(splits.bot):,}",
        flush=True,
    )

    folds = cross_validate(splits, config)
    summary = summarize(folds)
    model, threshold = train_final(splits, config)

    args.model_out.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "schema_version": SCHEMA_VERSION,
        "model": model,
        "feature_names": list(config.feature_names),
        "threshold": threshold,
        "trained_at": datetime.now(UTC).isoformat(),
        "config": asdict(config),
    }
    joblib.dump(bundle, args.model_out)

    sample = feature_matrix(splits.benign_test.head(200), config.feature_names)
    report = {
        "name": args.name,
        "trained_at": bundle["trained_at"],
        "config": asdict(config),
        "feature_names": list(config.feature_names),
        "rows": {
            "monday_benign_train": len(splits.benign_train),
            "friday_benign_validation": len(splits.benign_validation),
            "friday_benign_test": len(splits.benign_test),
            "bot": len(splits.bot),
        },
        "cross_validation": {"folds": folds, "summary": summary},
        "final_model": {
            "threshold": threshold,
            "file": str(args.model_out),
            "file_size_mb": args.model_out.stat().st_size / 1e6,
            "single_flow_latency_ms": single_flow_latency_ms(model, sample),
            "feature_importance": dict(
                zip(config.feature_names, map(float, model.feature_importances_), strict=True)
            ),
        },
        "elapsed_seconds": time.perf_counter() - started,
    }
    args.report_out.parent.mkdir(parents=True, exist_ok=True)
    args.report_out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(
        f"\nmean over {config.folds} folds: Bot {summary['bot_detection_mean']:.1%} "
        f"(min {summary['bot_detection_min']:.1%}), "
        f"FPR {summary['false_positive_rate_mean']:.2%}"
    )
    print(
        "worst-case padding removed: "
        f"Bot {summary['depadded_bot_detection_mean']:.1%}, "
        f"FPR {summary['depadded_false_positive_rate_mean']:.2%}"
    )
    print(f"model: {args.model_out} (threshold {threshold:.4f})")
    print(f"report: {args.report_out}")


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as error:
        raise SystemExit(
            f"Missing input: {error.filename or error}. Put the CICIDS2017 CSV files in monitoring/datasets/ (see README, Full reproduction)."
        ) from None
