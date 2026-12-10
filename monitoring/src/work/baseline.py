"""P2 model training: benign vs. Bot/PortScan classifier on CICIDS2017 with 4 simple features.

Kept to reproduce the P2 numbers and as the starting point of the audit (work.audit_p2).
It uses a random 80/20 row split, which the audit shows is over-optimistic; the engine
uses the Bot model from work.train_bot instead.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier

ALGORITHMS = (
    "hist_gradient_boosting",
    "random_forest",
    "decision_tree",
)

FEATURE_NAMES = (
    "packet_count",
    "byte_count",
    "bytes_per_packet",
    "destination_port",
)

RAW_FEATURE_COLUMNS = {
    "Destination Port",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Label",
}

SELECTED_FILES = (
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
)
# Only Bot and PortScan are used: the two threats a single home PC can see from its own
# traffic. DoS, DDoS and infiltration days were left out of scope.

SCENARIO_FAMILIES = {
    "BENIGN": "benign",
    "Bot": "botnet",
    "PortScan": "port_scan",
}

SCENARIO_RATIONALE = {
    "Bot": "A compromised PC may communicate with botnet infrastructure.",
    "PortScan": "A PC may receive scans or scan other devices after infection.",
}


@dataclass(frozen=True, slots=True)
class TrainingConfig:
    algorithm: str
    dataset_dir: str
    model_out: str
    report_out: str
    max_per_scenario: int
    max_iterations: int
    n_estimators: int
    max_depth: int | None
    min_samples_leaf: int
    test_size: float
    random_state: int
    chunk_size: int


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def parse_args() -> argparse.Namespace:
    root = _project_root()
    parser = argparse.ArgumentParser(
        description="Train a deployable CICIDS2017 binary baseline for a home PC.",
    )
    parser.add_argument(
        "--algorithm",
        choices=ALGORITHMS,
        default="decision_tree",
        help="Classifier to train (default: decision_tree).",
    )
    parser.add_argument("--dataset-dir", type=Path, default=root / "datasets",
                        help="folder with the CICIDS2017 per-day CSVs (Monday, Friday)")
    parser.add_argument(
        "--model-out",
        type=Path,
        default=None,
        help="Defaults to an algorithm-specific file in model_artifacts/.",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Defaults to an algorithm-specific file in reports/.",
    )
    parser.add_argument(
        "--max-per-scenario",
        type=int,
        default=200_000,
        help="Maximum rows kept per CICIDS2017 label, so BENIGN does not swamp the attacks.",
    )
    parser.add_argument("--max-iterations", type=int, default=150,
                        help="boosting rounds (hist_gradient_boosting only)")
    parser.add_argument("--n-estimators", type=int, default=200,
                        help="number of trees (random_forest only)")
    parser.add_argument("--max-depth", type=int, default=None,
                        help="tree depth limit (default: none)")
    parser.add_argument("--min-samples-leaf", type=int, default=1,
                        help="minimum rows per tree leaf")
    parser.add_argument("--test-size", type=float, default=0.2,
                        help="share of rows held out for testing (random split)")
    parser.add_argument("--random-state", type=int, default=42,
                        help="seed for sampling, split and model")
    parser.add_argument("--chunk-size", type=int, default=100_000,
                        help="CSV rows read at a time, to bound memory")
    return parser.parse_args()


def _validate_args(args: argparse.Namespace) -> None:
    if args.max_per_scenario < 2:
        raise SystemExit("--max-per-scenario must be at least 2")
    if args.max_iterations < 1:
        raise SystemExit("--max-iterations must be greater than zero")
    if args.n_estimators < 1:
        raise SystemExit("--n-estimators must be greater than zero")
    if args.max_depth is not None and args.max_depth < 1:
        raise SystemExit("--max-depth must be greater than zero")
    if args.min_samples_leaf < 1:
        raise SystemExit("--min-samples-leaf must be greater than zero")
    if not 0.0 < args.test_size < 1.0:
        raise SystemExit("--test-size must be between 0 and 1")
    if args.chunk_size < 1:
        raise SystemExit("--chunk-size must be greater than zero")


def _selected_paths(dataset_dir: Path) -> list[Path]:
    paths = [dataset_dir / name for name in SELECTED_FILES]
    missing = [str(path) for path in paths if not path.is_file()]
    if missing:
        missing_text = "\n  ".join(missing)
        raise FileNotFoundError(f"Missing CICIDS2017 files:\n  {missing_text}")
    return paths


def build_deployable_features(raw: pd.DataFrame) -> pd.DataFrame:
    """Convert CICFlowMeter columns into the live engine's four features."""
    numeric = raw.drop(columns=["Label"]).apply(pd.to_numeric, errors="coerce")
    packet_count = numeric["Total Fwd Packets"] + numeric["Total Backward Packets"]
    byte_count = numeric["Total Length of Fwd Packets"] + numeric["Total Length of Bwd Packets"]
    safe_packet_count = packet_count.where(packet_count > 0, 1.0)

    return pd.DataFrame(
        {
            "packet_count": packet_count,
            "byte_count": byte_count,
            "bytes_per_packet": byte_count / safe_packet_count,
            "destination_port": numeric["Destination Port"],
        },
        index=raw.index,
    ).replace([np.inf, -np.inf], np.nan)


def load_selected_dataset(
    dataset_dir: Path,
    max_per_scenario: int,
    chunk_size: int,
    random_state: int,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load the Bot, PortScan and BENIGN rows, keeping at most max_per_scenario per label.

    Each row gets a random priority and the lowest ones are kept, so the sample is the
    same for a given seed even though the CSVs are read in chunks.
    """
    rng = np.random.default_rng(random_state)
    samples: dict[str, pd.DataFrame] = {}
    observed_counts: Counter[str] = Counter()
    selected_counts: Counter[str] = Counter()
    invalid_rows = 0

    for path in _selected_paths(dataset_dir):
        print(f"Reading {path.name}...")
        chunks = pd.read_csv(
            path,
            usecols=lambda column: str(column).strip() in RAW_FEATURE_COLUMNS,
            chunksize=chunk_size,
            encoding="utf-8-sig",
            encoding_errors="replace",
            low_memory=False,
        )

        for raw in chunks:
            raw.columns = [str(column).strip() for column in raw.columns]
            labels = raw["Label"].astype(str).str.strip()
            observed_counts.update(labels.value_counts().to_dict())

            selected_mask = labels.isin(SCENARIO_FAMILIES)
            if not selected_mask.any():
                continue

            selected_raw = raw.loc[selected_mask].copy()
            selected_labels = labels.loc[selected_mask]
            features = build_deployable_features(selected_raw)
            valid_mask = features.notna().all(axis=1)
            invalid_rows += int((~valid_mask).sum())
            features = features.loc[valid_mask].copy()
            selected_labels = selected_labels.loc[valid_mask]

            features["scenario"] = selected_labels.to_numpy()
            features["target"] = (selected_labels != "BENIGN").astype(np.int8).to_numpy()
            features["_priority"] = rng.random(len(features))
            selected_counts.update(selected_labels.value_counts().to_dict())

            for scenario, group in features.groupby("scenario", sort=False):
                combined = pd.concat(
                    [samples.get(str(scenario)), group],
                    ignore_index=True,
                )
                if len(combined) > max_per_scenario:
                    combined = combined.nsmallest(max_per_scenario, "_priority")
                samples[str(scenario)] = combined

    if not samples:
        raise RuntimeError("No selected CICIDS2017 rows were found")

    data = pd.concat(samples.values(), ignore_index=True)
    data = data.drop(columns="_priority").sample(frac=1.0, random_state=random_state)
    data = data.reset_index(drop=True)
    sampled_counts = data["scenario"].value_counts().sort_index().to_dict()

    summary = {
        "files": list(SELECTED_FILES),
        "observed_label_counts": dict(sorted(observed_counts.items())),
        "selected_label_counts_before_sampling": dict(sorted(selected_counts.items())),
        "sampled_label_counts": {key: int(value) for key, value in sampled_counts.items()},
        "invalid_selected_rows_removed": invalid_rows,
    }
    return data, summary


def _per_scenario_metrics(
    scenarios: pd.Series,
    y_true: np.ndarray,
    y_pred: np.ndarray,
) -> dict[str, dict[str, float | int | str]]:
    results: dict[str, dict[str, float | int | str]] = {}
    for scenario in sorted(scenarios.unique()):
        mask = scenarios.to_numpy() == scenario
        support = int(mask.sum())
        predicted_threat_rate = float(np.mean(y_pred[mask]))
        metric_name = "false_positive_rate" if scenario == "BENIGN" else "detection_rate"
        results[str(scenario)] = {
            "family": SCENARIO_FAMILIES[str(scenario)],
            "support": support,
            metric_name: predicted_threat_rate,
        }
    return results


def build_classifier(config: TrainingConfig) -> Any:
    """Create the chosen classifier; class weights offset the small number of Bot rows."""
    if config.algorithm == "hist_gradient_boosting":
        return HistGradientBoostingClassifier(
            learning_rate=0.08,
            max_iter=config.max_iterations,
            max_leaf_nodes=31,
            l2_regularization=1.0,
            class_weight="balanced",
            random_state=config.random_state,
        )
    if config.algorithm == "random_forest":
        return RandomForestClassifier(
            n_estimators=config.n_estimators,
            max_depth=config.max_depth,
            min_samples_leaf=config.min_samples_leaf,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=config.random_state,
        )
    if config.algorithm == "decision_tree":
        return DecisionTreeClassifier(
            max_depth=config.max_depth,
            min_samples_leaf=config.min_samples_leaf,
            class_weight="balanced",
            random_state=config.random_state,
        )
    raise ValueError(f"Unsupported algorithm: {config.algorithm}")


def train_and_evaluate(
    data: pd.DataFrame,
    dataset_summary: dict[str, Any],
    config: TrainingConfig,
) -> tuple[dict[str, Any], dict[str, Any]]:
    indices = np.arange(len(data))
    train_indices, test_indices = train_test_split(
        indices,
        test_size=config.test_size,
        random_state=config.random_state,
        stratify=data["scenario"],
    )

    x_train = data.loc[train_indices, FEATURE_NAMES]
    x_test = data.loc[test_indices, FEATURE_NAMES]
    y_train = data.loc[train_indices, "target"].to_numpy()
    y_test = data.loc[test_indices, "target"].to_numpy()

    model = build_classifier(config)
    model.fit(x_train, y_train)

    threat_probability = model.predict_proba(x_test)[:, 1]
    prediction = (threat_probability >= 0.5).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(y_test, prediction, labels=[0, 1]).ravel()

    report = {
        "created_at": datetime.now(UTC).isoformat(),
        "dataset": "CICIDS2017",
        "task": "binary home-PC traffic risk classification",
        "algorithm": config.algorithm,
        "positive_class": "potentially_dangerous",
        "threshold": 0.5,
        "features": list(FEATURE_NAMES),
        "selected_scenario_families": sorted(set(SCENARIO_FAMILIES.values())),
        "scenario_rationale": SCENARIO_RATIONALE,
        "dataset_summary": dataset_summary,
        "split": {
            "method": "stratified random row split by original scenario label",
            "test_size": config.test_size,
            "random_state": config.random_state,
            "train_rows": len(train_indices),
            "test_rows": len(test_indices),
            "warning": (
                "Rows from the same capture can occur in both sets. "
                "Treat this score as an optimistic internal baseline."
            ),
        },
        "metrics": {
            "accuracy": float(accuracy_score(y_test, prediction)),
            "balanced_accuracy": float(balanced_accuracy_score(y_test, prediction)),
            "precision": float(precision_score(y_test, prediction, zero_division=0)),
            "recall": float(recall_score(y_test, prediction, zero_division=0)),
            "f1": float(f1_score(y_test, prediction, zero_division=0)),
            "roc_auc": float(roc_auc_score(y_test, threat_probability)),
            "average_precision": float(average_precision_score(y_test, threat_probability)),
            "confusion_matrix": {
                "true_negative": int(tn),
                "false_positive": int(fp),
                "false_negative": int(fn),
                "true_positive": int(tp),
            },
            "classification_report": classification_report(
                y_test,
                prediction,
                labels=[0, 1],
                target_names=["benign", "potentially_dangerous"],
                output_dict=True,
                zero_division=0,
            ),
            "per_scenario": _per_scenario_metrics(
                data.loc[test_indices, "scenario"],
                y_test,
                prediction,
            ),
        },
        "limitations": [
            "CICIDS2017 is a controlled 2017 testbed, not current home-PC traffic.",
            "The random row split can share capture-session patterns across both sets.",
            "Bot has far fewer rows than BENIGN and PortScan.",
            "Destination port can become a dataset-specific shortcut.",
            "Only four deployable flow features are used.",
        ],
        "training_config": asdict(config),
    }

    bundle = {
        "schema_version": 2,
        "model": model,
        "algorithm": config.algorithm,
        "feature_names": list(FEATURE_NAMES),
        "threshold": 0.5,
        "positive_label": "potentially_dangerous",
        "dataset": "CICIDS2017",
        "selected_scenarios": dict(SCENARIO_FAMILIES),
        "metrics": report["metrics"],
    }
    return bundle, report


def _print_score(report: dict[str, Any]) -> None:
    metrics = report["metrics"]
    print(f"\nBaseline result: {report['algorithm']}")
    print(f"  Accuracy:          {metrics['accuracy']:.4f}")
    print(f"  Balanced accuracy: {metrics['balanced_accuracy']:.4f}")
    print(f"  Precision:         {metrics['precision']:.4f}")
    print(f"  Recall:            {metrics['recall']:.4f}")
    print(f"  F1:                {metrics['f1']:.4f}")
    print(f"  ROC AUC:           {metrics['roc_auc']:.4f}")
    print(f"  Average precision: {metrics['average_precision']:.4f}")

    print("\nPer-scenario test result")
    for scenario, values in metrics["per_scenario"].items():
        rate_name = "false_positive_rate" if scenario == "BENIGN" else "detection_rate"
        print(
            f"  {scenario:<20} support={values['support']:<7} {rate_name}={values[rate_name]:.4f}"
        )


def main() -> None:
    args = parse_args()
    _validate_args(args)
    root = _project_root()
    model_out = args.model_out or (
        root / "model_artifacts" / f"cicids2017_home_pc_{args.algorithm}.joblib"
    )
    report_out = args.report_out or (
        root / "reports" / f"cicids2017_home_pc_{args.algorithm}_metrics.json"
    )
    config = TrainingConfig(
        algorithm=args.algorithm,
        dataset_dir=str(args.dataset_dir.resolve()),
        model_out=str(model_out.resolve()),
        report_out=str(report_out.resolve()),
        max_per_scenario=args.max_per_scenario,
        max_iterations=args.max_iterations,
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        min_samples_leaf=args.min_samples_leaf,
        test_size=args.test_size,
        random_state=args.random_state,
        chunk_size=args.chunk_size,
    )

    data, dataset_summary = load_selected_dataset(
        args.dataset_dir,
        max_per_scenario=args.max_per_scenario,
        chunk_size=args.chunk_size,
        random_state=args.random_state,
    )
    print(f"Training with {len(data):,} rows and {len(FEATURE_NAMES)} features...")
    bundle, report = train_and_evaluate(data, dataset_summary, config)

    model_out.parent.mkdir(parents=True, exist_ok=True)
    report_out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, model_out)
    report_out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    _print_score(report)
    print(f"\nModel:  {model_out}")
    print(f"Report: {report_out}")


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as error:
        raise SystemExit(
            f"Missing input: {error.filename or error}. Put the CICIDS2017 CSV files in monitoring/datasets/ (see README, Full reproduction)."
        ) from None
