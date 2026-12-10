"""Feature-extractor interface and the 4 features of the old P2 model."""

from __future__ import annotations

from typing import Protocol

from home_net_monitor.domain import NetworkFlow

FeatureVector = dict[str, float]


class FeatureExtractor(Protocol):
    def extract(self, flow: NetworkFlow) -> FeatureVector: ...


class BasicFeatureExtractor:
    """The P2 model's 4 features (packet count, bytes, bytes per packet, destination port)."""

    def extract(self, flow: NetworkFlow) -> FeatureVector:
        return {
            "packet_count": float(flow.packet_count),
            "byte_count": float(flow.byte_count),
            "bytes_per_packet": flow.byte_count / max(flow.packet_count, 1),
            "destination_port": float(flow.destination_port),
        }
