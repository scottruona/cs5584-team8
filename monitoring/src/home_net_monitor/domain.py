from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True)
class NetworkFlow:
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packet_count: int
    byte_count: int
    observed_at: datetime = field(default_factory=utc_now)


@dataclass(frozen=True, slots=True)
class Detection:
    threat: bool
    score: float
    label: str
    details: dict[str, Any] = field(default_factory=dict)

