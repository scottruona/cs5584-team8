from __future__ import annotations

from typing import Protocol

from home_net_monitor.domain import NetworkFlow


FeatureVector = dict[str, float]


class FeatureExtractor(Protocol):
    def extract(self, flow: NetworkFlow) -> FeatureVector: ...


class BasicFeatureExtractor:
    """Minimal numeric features shared by most flow-based models."""

    def extract(self, flow: NetworkFlow) -> FeatureVector:
        return {
            "packet_count": float(flow.packet_count),
            "byte_count": float(flow.byte_count),
            "bytes_per_packet": flow.byte_count / max(flow.packet_count, 1),
            "destination_port": float(flow.destination_port),
        }

