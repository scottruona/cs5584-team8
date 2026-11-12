"""Map how the Bot model's score depends on message size alone.

Takes the main beacon flows recorded in a testbed run (flows.jsonl), keeps their
measured packet counts and timing, and replaces only the forward and backward
payload bytes with each value on a grid. The result shows which sizes the model
calls suspicious. The flows are synthetic: real traffic of another size could also
differ in packet count, so the live size sweep is the check on this map.

Run from monitoring/src:
    python -m work.size_sweep ../testbed/runs/<id>/flows.jsonl
"""

from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

from home_net_monitor.detection.bot_detector import BotModelDetector
from home_net_monitor.features.flow_features import compute_features

DEFAULT_MODEL = Path(__file__).resolve().parents[2] / "model_artifacts" / "bot_rf_v1.joblib"
# 2-byte steps: a coarser grid can step over the narrow suspicious band entirely.
DEFAULT_GRID = tuple(range(0, 1501, 2))


def load_template(flows_path: Path, port: int | None) -> dict[str, float]:
    """Median packet counts and timing of the recorded flows that carried data both ways."""
    rows = []
    with flows_path.open(encoding="utf-8") as stream:
        for line in stream:
            flow = json.loads(line)["flow"]
            if port is not None and flow["destination_port"] != port:
                continue
            if flow["fwd_bytes"] > 0 and flow["bwd_bytes"] > 0:
                rows.append(flow)
    if not rows:
        raise SystemExit(f"No flow with data in both directions in {flows_path}")
    fields = ("fwd_packets", "bwd_packets", "duration", "iat_mean", "iat_max")
    template = {name: statistics.median(row[name] for row in rows) for name in fields}
    template["flows"] = len(rows)
    return template


def sweep(
    detector: BotModelDetector, template: dict[str, float], grid: tuple[int, ...]
) -> list[dict[str, float]]:
    vectors, cells = [], []
    for fwd in grid:
        for bwd in grid:
            vectors.append(
                compute_features(
                    round(template["fwd_packets"]),
                    round(template["bwd_packets"]),
                    fwd,
                    bwd,
                    template["duration"] * 1e6,
                    template["iat_mean"] * 1e6,
                    template["iat_max"] * 1e6,
                )
            )
            cells.append((fwd, bwd))
    detections = detector.predict_many(vectors)
    return [
        {"fwd_bytes": fwd, "bwd_bytes": bwd, "score": d.score, "suspicious": d.threat}
        for (fwd, bwd), d in zip(cells, detections, strict=True)
    ]


def response_band(cells: list[dict[str, float]]) -> list[int]:
    """Response sizes that are suspicious for more than half of the request sizes."""
    by_response: dict[int, list[bool]] = {}
    for cell in cells:
        by_response.setdefault(int(cell["bwd_bytes"]), []).append(bool(cell["suspicious"]))
    return [size for size, hits in sorted(by_response.items()) if sum(hits) > len(hits) / 2]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flows", type=Path, help="flows.jsonl from a beacon run")
    parser.add_argument("--port", type=int, default=None, help="Only flows to this port")
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--out", type=Path, default=None, help="Write the grid as JSON")
    args = parser.parse_args()

    detector = BotModelDetector.load(args.model)
    template = load_template(args.flows, args.port)
    cells = sweep(detector, template, DEFAULT_GRID)
    suspicious = [c for c in cells if c["suspicious"]]

    print(f"template from {template['flows']} flows: {template}")
    print(f"threshold {detector.threshold:.4f}")
    share = len(suspicious) / len(cells)
    print(f"suspicious cells: {len(suspicious)} / {len(cells)} ({share:.2%})")
    band = response_band(cells)
    if band:
        print(f"response sizes suspicious for most requests: {band[0]}-{band[-1]} B ({len(band)})")
    inside = [c for c in suspicious if band and band[0] - 15 <= c["bwd_bytes"] <= band[-1] + 15]
    if suspicious:
        print(f"suspicious cells within 15 B of that band: {len(inside) / len(suspicious):.1%}")
    if args.out:
        result = {"template": template, "threshold": detector.threshold, "cells": cells}
        args.out.write_text(json.dumps(result, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
