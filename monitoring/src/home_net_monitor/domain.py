from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True)
class NetworkFlow:
    """A bidirectional connection. "Forward" is the direction of the first packet.

    byte_count and the fwd/bwd byte counts are payload bytes (no headers or padding).
    """

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packet_count: int
    byte_count: int
    observed_at: datetime = field(default_factory=utc_now)
    start_time: float = 0.0
    duration: float = 0.0
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    iat_mean: float = 0.0
    iat_max: float = 0.0
    end_reason: str = ""


@dataclass(frozen=True, slots=True)
class Detection:
    threat: bool
    score: float
    label: str
    details: dict[str, Any] = field(default_factory=dict)

