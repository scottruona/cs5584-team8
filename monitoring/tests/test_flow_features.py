"""Tests that training (CSV) and the live engine compute the same features."""

from __future__ import annotations

import math
from pathlib import Path

import pytest

from home_net_monitor.capture.flow_table import FlowTable
from home_net_monitor.capture.packet import PacketInfo
from home_net_monitor.features.flow_features import (
    CSV_COLUMNS,
    FEATURE_NAMES,
    compute_features,
    features_from_csv_row,
    features_from_flow,
)

PC, SERVER = "192.168.56.1", "192.168.56.20"
FRIDAY = Path(__file__).parents[1] / "datasets" / "Friday-WorkingHours-Morning.pcap_ISCX.csv"


def tcp(t: float, outbound: bool, flags: str, payload: int = 0) -> PacketInfo:
    if outbound:
        return PacketInfo(t, PC, SERVER, 50000, 443, "TCP", flags, payload)
    return PacketInfo(t, SERVER, PC, 443, 50000, "TCP", flags, payload)


def http_like_flows():
    """One request/response connection, split into flows by the engine's flow table.

    Following CICFlowMeter, the first FIN (the client's here) ends the main flow and
    the rest of the teardown becomes a two-packet appendix flow.
    """
    table = FlowTable()
    packets = [
        tcp(10.00, True, "S"),
        tcp(10.01, False, "SA"),
        tcp(10.02, True, "A"),
        tcp(10.03, True, "PA", 120),
        tcp(10.08, False, "PA", 350),
        tcp(10.09, True, "FA"),
        tcp(10.10, False, "FA"),
        tcp(10.11, True, "A"),
    ]
    finished = [flow for packet in packets for flow in table.add(packet)]
    return finished + table.flush()


def test_same_flow_gives_same_features_from_engine_and_csv() -> None:
    main, appendix = http_like_flows()
    # The rows CICFlowMeter writes for this connection: times in microseconds.
    main_row = {
        "Total Fwd Packets": 4,
        "Total Backward Packets": 2,
        "Total Length of Fwd Packets": 120,
        "Total Length of Bwd Packets": 350,
        "Flow Duration": 90_000,
        "Flow IAT Mean": 90_000 / 5,
        "Flow IAT Max": 50_000,
    }
    # The appendix: server FIN + client ACK, with 6 bytes of Ethernet padding each.
    appendix_row = {
        "Total Fwd Packets": 1,
        "Total Backward Packets": 1,
        "Total Length of Fwd Packets": 6,
        "Total Length of Bwd Packets": 6,
        "Flow Duration": 10_000,
        "Flow IAT Mean": 10_000,
        "Flow IAT Max": 10_000,
    }

    for flow, row in ((main, main_row), (appendix, appendix_row)):
        live = features_from_flow(flow)
        csv = features_from_csv_row(row)
        assert tuple(live) == FEATURE_NAMES == tuple(csv)
        for name in FEATURE_NAMES:
            assert live[name] == pytest.approx(csv[name], rel=1e-6), name

    assert main.end_reason == "fin"
    assert features_from_flow(main)["pkt_rate"] == pytest.approx(6 / 0.09)
    assert appendix.source_ip == SERVER  # the appendix starts with the server's FIN


def test_padding_only_direction_counts_as_no_payload() -> None:
    # CICFlowMeter recorded 6 bytes of Ethernet padding for a bare RST; the engine sees 0.
    padded = compute_features(1, 1, 0, 6, 1000, 1000, 1000)
    clean = compute_features(1, 1, 0, 0, 1000, 1000, 1000)
    assert padded == clean


def test_payload_just_above_padding_is_kept() -> None:
    features = compute_features(2, 0, 14, 0, 1000, 1000, 1000)
    assert features["fwd_bytes"] == 14.0


def test_single_packet_flow_has_finite_features() -> None:
    features = compute_features(1, 0, 0, 0, 0, 0, 0)
    assert all(math.isfinite(value) for value in features.values())
    assert features["bwd_ratio"] == 0.0


def test_negative_csv_times_are_clamped() -> None:
    # A few CICIDS2017 rows have negative durations.
    features = compute_features(2, 0, 0, 0, -5, -1, -1)
    assert features["duration"] == features["iat_mean"] == features["iat_max"] == 0.0


def test_real_csv_rows_produce_valid_features() -> None:
    pd = pytest.importorskip("pandas")
    if not FRIDAY.exists():
        pytest.skip("CICIDS2017 CSV not available")
    frame = pd.read_csv(FRIDAY, nrows=5000, skipinitialspace=True)
    frame.columns = [str(column).strip() for column in frame.columns]
    assert set(CSV_COLUMNS.values()) <= set(frame.columns)

    rows = frame[list(CSV_COLUMNS.values())].to_dict("records")
    features = [features_from_csv_row(row) for row in rows]

    for vector in features:
        assert all(math.isfinite(value) and value >= 0 for value in vector.values())
