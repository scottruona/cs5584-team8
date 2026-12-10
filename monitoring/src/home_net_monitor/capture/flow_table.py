"""Groups packets into two-way flows (connections) for the Bot model."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from home_net_monitor.capture.packet import PacketInfo
from home_net_monitor.domain import NetworkFlow

Endpoint = tuple[str, int]
FlowKey = tuple[str, Endpoint, Endpoint]


def flow_key(packet: PacketInfo) -> FlowKey:
    """The same key for both directions of a connection."""
    a = (packet.source_ip, packet.source_port)
    b = (packet.destination_ip, packet.destination_port)
    return (packet.protocol, *sorted((a, b)))  # type: ignore[return-value]


@dataclass
class _FlowState:
    first: PacketInfo
    last_seen: float
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    iat_sum: float = 0.0
    iat_max: float = 0.0

    def add(self, packet: PacketInfo) -> None:
        forward = (packet.source_ip, packet.source_port) == (
            self.first.source_ip,
            self.first.source_port,
        )
        if self.fwd_packets + self.bwd_packets > 0:
            gap = max(packet.timestamp - self.last_seen, 0.0)
            self.iat_sum += gap
            self.iat_max = max(self.iat_max, gap)
        self.last_seen = max(self.last_seen, packet.timestamp)
        if forward:
            self.fwd_packets += 1
            self.fwd_bytes += packet.payload_bytes
        else:
            self.bwd_packets += 1
            self.bwd_bytes += packet.payload_bytes

    def to_flow(self, end_reason: str) -> NetworkFlow:
        packets = self.fwd_packets + self.bwd_packets
        return NetworkFlow(
            source_ip=self.first.source_ip,
            destination_ip=self.first.destination_ip,
            source_port=self.first.source_port,
            destination_port=self.first.destination_port,
            protocol=self.first.protocol,
            packet_count=packets,
            byte_count=self.fwd_bytes + self.bwd_bytes,
            observed_at=datetime.fromtimestamp(self.last_seen, UTC),
            start_time=self.first.timestamp,
            duration=self.last_seen - self.first.timestamp,
            fwd_packets=self.fwd_packets,
            bwd_packets=self.bwd_packets,
            fwd_bytes=self.fwd_bytes,
            bwd_bytes=self.bwd_bytes,
            iat_mean=self.iat_sum / (packets - 1) if packets > 1 else 0.0,
            iat_max=self.iat_max,
            end_reason=end_reason,
        )


class FlowTable:
    """Split packets into flows exactly as CICFlowMeter did for CICIDS2017.

    The Bot model was trained on CICIDS2017 flows, so live flows must be cut the
    same way or their features will not match (rules from CICFlowMeter
    FlowGenerator.addPacket, commit eaa853d):
    - The first FIN ends the flow; the rest of the teardown becomes a short new flow.
    - RST does not end a flow.
    - A flow ends active_timeout (120 s) after its first packet.
    max_flows caps memory; the oldest open flow is ended first.
    """

    def __init__(self, active_timeout: float = 120.0, max_flows: int = 100_000) -> None:
        self._active_timeout = active_timeout
        self._max_flows = max_flows
        self._flows: dict[FlowKey, _FlowState] = {}

    def __len__(self) -> int:
        return len(self._flows)

    def add(self, packet: PacketInfo) -> list[NetworkFlow]:
        """Add a packet. Returns flows that ended because of it."""
        finished: list[NetworkFlow] = []
        key = flow_key(packet)
        state = self._flows.get(key)
        if state is not None and packet.timestamp - state.first.timestamp > self._active_timeout:
            finished.append(self._flows.pop(key).to_flow("timeout"))
            state = None
        if state is None:
            # A new flow starts with any packet, including a FIN or RST.
            if len(self._flows) >= self._max_flows:
                oldest = next(iter(self._flows))
                finished.append(self._flows.pop(oldest).to_flow("evicted"))
            state = _FlowState(first=packet, last_seen=packet.timestamp)
            self._flows[key] = state
            state.add(packet)
            return finished
        state.add(packet)
        if "F" in packet.tcp_flags:
            finished.append(self._flows.pop(key).to_flow("fin"))
        return finished

    def expire(self, now: float) -> list[NetworkFlow]:
        """End flows older than active_timeout, even if no further packet arrives."""
        finished = []
        for key, state in list(self._flows.items()):
            if now - state.first.timestamp > self._active_timeout:
                finished.append(self._flows.pop(key).to_flow("timeout"))
        return finished

    def flush(self) -> list[NetworkFlow]:
        """End every open flow, for shutdown."""
        finished = [state.to_flow("shutdown") for state in self._flows.values()]
        self._flows.clear()
        return finished
