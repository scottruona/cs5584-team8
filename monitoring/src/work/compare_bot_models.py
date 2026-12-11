"""Single decision tree vs. the engine's random forest, under the same Bot evaluation.

Both models get the same rows, the same 10 features, the same threshold rule (top 0.5% of
benign validation scores) and the same 5 time-ordered Bot blocks (work.train_bot). The
tree has the forest's limits (depth 16, at least 2 rows per leaf), so only the number of
trees differs. The P2 Decision Tree is not used here: it had other features (including
the port) and another task (benign / Bot / PortScan).

Usage (from monitoring/src):
  python -m work.compare_bot_models --out ..\\reports\\bot_model_comparison.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.tree import DecisionTreeClassifier

from work.train_bot import TrainingConfig, build_model, cross_validate, make_splits


def single_tree(config: TrainingConfig) -> DecisionTreeClassifier:
    return DecisionTreeClassifier(
        max_depth=config.max_depth,
        min_samples_leaf=config.min_samples_leaf,
        random_state=config.random_state,
    )


MODELS = {"decision_tree": single_tree, "random_forest": build_model}


def summary(folds: list[dict[str, Any]]) -> dict[str, float]:
    def values(key: str) -> np.ndarray:
        return np.array([fold[key] for fold in folds], dtype=float)

    detection = values("bot_detection")
    false_positives = values("false_positive_rate")
    distinct = values("distinct_validation_scores")
    return {
        "bot_detection_mean": float(detection.mean()),
        "bot_detection_min": float(detection.min()),
        "false_positive_rate_min": float(false_positives.min()),
        "false_positive_rate_max": float(false_positives.max()),
        "depadded_bot_detection_mean": float(values("depadded_bot_detection").mean()),
        "distinct_validation_scores_min": int(distinct.min()),
        "distinct_validation_scores_max": int(distinct.max()),
    }


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dataset-dir", type=Path, default=root / "datasets",
                        help="folder with the CICIDS2017 per-day CSVs (Monday, Friday)")
    parser.add_argument("--out", type=Path, default=root / "reports" / "bot_model_comparison.json")
    args = parser.parse_args()

    config = TrainingConfig()
    splits = make_splits(args.dataset_dir, config)
    results = {}
    for name, build in MODELS.items():
        print(f"== {name}", flush=True)
        folds = cross_validate(splits, config, build)
        results[name] = {"folds": folds, "summary": summary(folds)}

    print(f"\n{'':15}{'Bot mean':>9}{'Bot min':>9}{'FPR range':>15}"
          f"{'padding removed':>17}{'distinct scores':>17}")
    for name, result in results.items():
        s = result["summary"]
        print(
            f"{name:15}{s['bot_detection_mean']:>9.1%}{s['bot_detection_min']:>9.1%}"
            f"{s['false_positive_rate_min']:>8.2%}-{s['false_positive_rate_max']:.2%}"
            f"{s['depadded_bot_detection_mean']:>17.1%}"
            f"{s['distinct_validation_scores_min']:>9,}-{s['distinct_validation_scores_max']:,}"
        )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"saved: {args.out}")


if __name__ == "__main__":
    main()
