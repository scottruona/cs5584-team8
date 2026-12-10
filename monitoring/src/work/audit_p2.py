"""Audit of the P2 baseline: why its dataset scores did not carry over to a real PC.

The P2 baseline is the Decision Tree from work.baseline (4 features: packet count,
byte count, bytes per packet, destination port; random 80/20 split). This script
rebuilds exactly that model and split, then runs four checks:

1. Duplicates: share of test rows whose 4 feature values also appear in the training
   rows. Different flows become identical when summarized by 4 coarse numbers
   (a bot repeats the same check-in; nmap sends the same probe to each port), so a
   random split puts near-copies on both sides and the test score measures recall
   of seen rows rather than generalization.
2. Port shortcut: Bot detection on test rows to port 8080 versus other ports, and
   again after changing only the port of the 8080 rows to 443.
3. Padding: CICFlowMeter counted Ethernet padding as payload, so empty scan packets
   appear as about 6 bytes. The engine sees the true 0 bytes. The PortScan test rows
   with at most 6 bytes per packet are scored as recorded and with the bytes set to 0.
4. Time-block split: the same algorithm retrained without random mixing. Benign
   rows train on Monday and are tested on Friday; Bot and PortScan rows are cut into
   5 contiguous blocks in file order (capture time order), and each block is held out
   once. This is the same protocol as work.train_bot, so the numbers are comparable
   with the engine's Bot model.

Run from monitoring/src: python -m work.audit_p2
Output: ../reports/audit_p2.json and a summary on the console.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from work import baseline

FEATURES = list(baseline.FEATURE_NAMES)
PADDING_BYTES_PER_PACKET = 6
BLOCKS = 5


def _config(dataset_dir: Path, random_state: int) -> baseline.TrainingConfig:
    """The P2 baseline settings (work.baseline defaults, Decision Tree)."""
    return baseline.TrainingConfig(
        algorithm="decision_tree",
        dataset_dir=str(dataset_dir),
        model_out="",
        report_out="",
        max_per_scenario=200_000,
        max_iterations=150,
        n_estimators=200,
        max_depth=None,
        min_samples_leaf=1,
        test_size=0.2,
        random_state=random_state,
        chunk_size=100_000,
    )


def _rate(model: Any, rows: pd.DataFrame) -> float | None:
    if rows.empty:
        return None
    return float((model.predict_proba(rows[FEATURES])[:, 1] >= 0.5).mean())


def random_split_checks(dataset_dir: Path, random_state: int) -> dict[str, Any]:
    """Checks 1-3 on the P2 model and its own random split."""
    config = _config(dataset_dir, random_state)
    data, summary = baseline.load_selected_dataset(
        dataset_dir, config.max_per_scenario, config.chunk_size, random_state
    )
    bundle, report = baseline.train_and_evaluate(data, summary, config)
    model = bundle["model"]
    # Same call as baseline.train_and_evaluate, so the indices are the same split.
    train_idx, test_idx = train_test_split(
        np.arange(len(data)),
        test_size=config.test_size,
        random_state=random_state,
        stratify=data["scenario"],
    )
    train, test = data.loc[train_idx], data.loc[test_idx]

    seen = set(map(tuple, train[FEATURES].to_numpy()))
    duplicates = {}
    for scenario, group in test.groupby("scenario"):
        rows = list(map(tuple, group[FEATURES].to_numpy()))
        twins = sum(row in seen for row in rows)
        duplicates[str(scenario)] = {
            "test_rows": len(rows),
            "with_identical_training_row": twins,
            "share": twins / len(rows),
            "distinct_test_feature_rows": len(set(rows)),
        }

    bot = test[test["scenario"] == "Bot"]
    bot_8080 = bot[bot["destination_port"] == 8080]
    swapped = bot_8080.assign(destination_port=443)
    port = {
        "bot_test_rows_port_8080": len(bot_8080),
        "detection_port_8080": _rate(model, bot_8080),
        "bot_test_rows_other_ports": int((bot["destination_port"] != 8080).sum()),
        "detection_other_ports": _rate(model, bot[bot["destination_port"] != 8080]),
        "detection_port_8080_changed_to_443": _rate(model, swapped),
    }

    scan = test[test["scenario"] == "PortScan"]
    padded = scan[
        (scan["byte_count"] > 0)
        & (scan["byte_count"] <= PADDING_BYTES_PER_PACKET * scan["packet_count"])
    ]
    depadded = padded.assign(byte_count=0.0, bytes_per_packet=0.0)
    padding = {
        "portscan_test_rows": len(scan),
        "rows_with_padding_sized_payload": len(padded),
        "detection_as_recorded": _rate(model, padded),
        "detection_with_padding_removed": _rate(model, depadded),
        "detection_rows_recorded_as_6_bytes": _rate(model, scan[scan["byte_count"] == 6]),
    }
    return {
        "p2_random_split": report["metrics"]["per_scenario"],
        "duplicates": duplicates,
        "port_shortcut": port,
        "padding": padding,
        "port_map": port_map(model),
        "most_common_bot_rows": _top_rows(data[data["scenario"] == "Bot"]),
    }


def port_map(model: Any) -> dict[str, Any]:
    """P2 verdict for a 1-packet flow on every destination port.

    A scan probe that gets no reply is one packet with 0 payload bytes; CICFlowMeter
    would have recorded it as 6 bytes of padding. The flagged ports show what the
    model bases its verdict on when the flow itself carries no information.
    """
    ports = np.arange(1, 65536)
    result = {}
    for name, payload in (("0_bytes", 0.0), ("6_bytes_padding", 6.0)):
        rows = pd.DataFrame(
            {
                "packet_count": 1.0,
                "byte_count": payload,
                "bytes_per_packet": payload,
                "destination_port": ports.astype(float),
            }
        )
        flagged = ports[model.predict_proba(rows[FEATURES])[:, 1] >= 0.5]
        result[name] = {
            "flagged_share": float(len(flagged) / len(ports)),
            "flagged_port_range": [int(flagged.min()), int(flagged.max())] if len(flagged) else None,
            "contiguous": bool(len(flagged) and flagged.max() - flagged.min() + 1 == len(flagged)),
        }
    return result


def _top_rows(rows: pd.DataFrame, n: int = 3) -> list[dict[str, Any]]:
    counts = rows[FEATURES].value_counts().head(n)
    return [
        {**dict(zip(FEATURES, (float(v) for v in key), strict=True)), "rows": int(count)}
        for key, count in counts.items()
    ]


def _load_in_file_order(dataset_dir: Path, name: str) -> pd.DataFrame:
    raw = pd.read_csv(
        dataset_dir / name,
        usecols=lambda column: str(column).strip() in baseline.RAW_FEATURE_COLUMNS,
        encoding="utf-8-sig",
        encoding_errors="replace",
        low_memory=False,
    )
    raw.columns = [str(column).strip() for column in raw.columns]
    features = baseline.build_deployable_features(raw)
    features["label"] = raw["Label"].astype(str).str.strip().to_numpy()
    return features[features[FEATURES].notna().all(axis=1)].reset_index(drop=True)


def block_split(dataset_dir: Path, random_state: int) -> dict[str, Any]:
    """Check 4: retrain the P2 Decision Tree on a time-block split."""
    monday = _load_in_file_order(dataset_dir, "Monday-WorkingHours.pcap_ISCX.csv")
    morning = _load_in_file_order(dataset_dir, "Friday-WorkingHours-Morning.pcap_ISCX.csv")
    afternoon = _load_in_file_order(
        dataset_dir, "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
    )
    cap = _config(dataset_dir, random_state).max_per_scenario
    train_benign = monday[monday["label"] == "BENIGN"]
    train_benign = train_benign.sample(min(cap, len(train_benign)), random_state=random_state)
    test_benign = pd.concat(
        [morning[morning["label"] == "BENIGN"], afternoon[afternoon["label"] == "BENIGN"]]
    )
    bot = morning[morning["label"] == "Bot"].reset_index(drop=True)
    scan = afternoon[afternoon["label"] == "PortScan"].reset_index(drop=True)
    bot_blocks = np.array_split(np.arange(len(bot)), BLOCKS)
    scan_blocks = np.array_split(np.arange(len(scan)), BLOCKS)

    folds = []
    for k in range(BLOCKS):
        train = pd.concat(
            [train_benign, bot.drop(index=bot_blocks[k]), scan.drop(index=scan_blocks[k])]
        )
        target = (train["label"] != "BENIGN").astype(np.int8).to_numpy()
        model = baseline.build_classifier(_config(dataset_dir, random_state))
        model.fit(train[FEATURES], target)
        folds.append(
            {
                "fold": k + 1,
                "bot_detection": _rate(model, bot.iloc[bot_blocks[k]]),
                "portscan_detection": _rate(model, scan.iloc[scan_blocks[k]]),
                "benign_false_positive_rate": _rate(model, test_benign),
            }
        )
    mean = {
        key: float(np.mean([fold[key] for fold in folds]))
        for key in ("bot_detection", "portscan_detection", "benign_false_positive_rate")
    }
    return {
        "design": (
            "benign: train Monday (sampled to the P2 cap), test Friday; Bot and PortScan: "
            f"{BLOCKS} contiguous blocks in file order, each held out once"
        ),
        "rows": {
            "train_benign_monday": len(train_benign),
            "test_benign_friday": len(test_benign),
            "bot": len(bot),
            "portscan": len(scan),
        },
        "folds": folds,
        "mean": mean,
    }


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dataset-dir", type=Path, default=root / "datasets")
    parser.add_argument("--out", type=Path, default=root / "reports" / "audit_p2.json")
    parser.add_argument("--random-state", type=int, default=42)
    args = parser.parse_args()

    result = random_split_checks(args.dataset_dir, args.random_state)
    result["time_block_split"] = block_split(args.dataset_dir, args.random_state)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2), encoding="utf-8")

    pct = lambda value: "-" if value is None else f"{value:.1%}"
    split = result["p2_random_split"]
    print("\nP2 Decision Tree, random 80/20 split (as reported in P2)")
    print(f"  Bot {pct(split['Bot']['detection_rate'])}, "
          f"PortScan {pct(split['PortScan']['detection_rate'])}, "
          f"benign FPR {split['BENIGN']['false_positive_rate']:.2%}")
    print("1. Test rows with an identical training row")
    for scenario, item in result["duplicates"].items():
        print(f"  {scenario:9s} {pct(item['share'])} of {item['test_rows']}")
    port = result["port_shortcut"]
    print("2. Port shortcut (Bot test rows)")
    print(f"  port 8080 {pct(port['detection_port_8080'])}, "
          f"other ports {pct(port['detection_other_ports'])}, "
          f"8080 changed to 443 {pct(port['detection_port_8080_changed_to_443'])}")
    zero, six = result["port_map"]["0_bytes"], result["port_map"]["6_bytes_padding"]
    print(f"  1-packet flow on every port: 0 bytes flagged on {pct(zero['flagged_share'])} of ports "
          f"(range {zero['flagged_port_range']}, contiguous {zero['contiguous']}); "
          f"6 padding bytes flagged on {pct(six['flagged_share'])}")
    padding = result["padding"]
    print("3. Padding (PortScan test rows with <= 6 bytes per packet)")
    print(f"  as recorded {pct(padding['detection_as_recorded'])}, "
          f"padding removed (0 bytes) {pct(padding['detection_with_padding_removed'])}")
    block = result["time_block_split"]["mean"]
    print("4. Time-block split, same Decision Tree retrained (mean of 5 folds)")
    print(f"  Bot {pct(block['bot_detection'])}, PortScan {pct(block['portscan_detection'])}, "
          f"benign FPR {block['benign_false_positive_rate']:.2%}")
    print(f"\nWrote {args.out}")


if __name__ == "__main__":
    main()
