"""Flow features shared by model training (CICIDS2017 CSV) and the live engine.

Both sides must call compute_features so that a model sees the same numbers in
training and in real time. Destination port and TCP flags are deliberately not
used: the port let the P2 model memorize "8080 means Bot", and the CSV flag
columns are unreliable.
"""

from __future__ import annotations

from collections.abc import Mapping

from home_net_monitor.domain import NetworkFlow
from home_net_monitor.features.extractor import FeatureVector

# CICFlowMeter counted Ethernet padding as payload (6 bytes for a 20-byte TCP
# header, 2 bytes for 24). A direction averaging this little per packet is
# treated as carrying no payload, on both sides.
TINY_PAYLOAD_BYTES = 6.0
MICROSECONDS_PER_SECOND = 1_000_000.0

FEATURE_NAMES = (
    "fwd_packets",
    "bwd_packets",
    "fwd_bytes",
    "bwd_bytes",
    "bytes_per_packet",
    "duration",
    "iat_mean",
    "iat_max",
    "pkt_rate",
    "bwd_ratio",
)

# compute_features argument -> CICIDS2017 column (names after stripping spaces).
CSV_COLUMNS = {
    "fwd_packets": "Total Fwd Packets",
    "bwd_packets": "Total Backward Packets",
    "fwd_bytes": "Total Length of Fwd Packets",
    "bwd_bytes": "Total Length of Bwd Packets",
    "duration_us": "Flow Duration",
    "iat_mean_us": "Flow IAT Mean",
    "iat_max_us": "Flow IAT Max",
}


def _payload(byte_count: float, packet_count: float) -> float:
    if packet_count <= 0 or byte_count / packet_count <= TINY_PAYLOAD_BYTES:
        return 0.0
    return float(byte_count)


def compute_features(
    fwd_packets: float,
    bwd_packets: float,
    fwd_bytes: float,
    bwd_bytes: float,
    duration_us: float,
    iat_mean_us: float,
    iat_max_us: float,
) -> FeatureVector:
    """Compute the 10 model features. Times are in microseconds, as in CICIDS2017."""
    fwd = _payload(fwd_bytes, fwd_packets)
    bwd = _payload(bwd_bytes, bwd_packets)
    total = fwd_packets + bwd_packets
    duration = max(float(duration_us), 0.0)
    return {
        "fwd_packets": float(fwd_packets),
        "bwd_packets": float(bwd_packets),
        "fwd_bytes": fwd,
        "bwd_bytes": bwd,
        "bytes_per_packet": (fwd + bwd) / max(total, 1),
        "duration": duration,
        "iat_mean": max(float(iat_mean_us), 0.0),
        "iat_max": max(float(iat_max_us), 0.0),
        "pkt_rate": total / max(duration / MICROSECONDS_PER_SECOND, 1e-6),
        "bwd_ratio": bwd_packets / max(total, 1),
    }


def features_from_flow(flow: NetworkFlow) -> FeatureVector:
    """Features of a flow built by the live engine (times in seconds)."""
    return compute_features(
        fwd_packets=flow.fwd_packets,
        bwd_packets=flow.bwd_packets,
        fwd_bytes=flow.fwd_bytes,
        bwd_bytes=flow.bwd_bytes,
        duration_us=flow.duration * MICROSECONDS_PER_SECOND,
        iat_mean_us=flow.iat_mean * MICROSECONDS_PER_SECOND,
        iat_max_us=flow.iat_max * MICROSECONDS_PER_SECOND,
    )


def features_from_csv_row(row: Mapping[str, float]) -> FeatureVector:
    """Features of one CICIDS2017 row whose column names have been stripped."""
    return compute_features(**{arg: float(row[column]) for arg, column in CSV_COLUMNS.items()})


class FlowFeatureExtractor:
    """FeatureExtractor for the engine that uses the shared definition."""

    def extract(self, flow: NetworkFlow) -> FeatureVector:
        return features_from_flow(flow)
