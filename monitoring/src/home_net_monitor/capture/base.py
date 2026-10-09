from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from home_net_monitor.domain import NetworkFlow


class PacketSource(Protocol):
    """Interface implemented by a future Npcap/flow capture backend."""

    def collect(self) -> Iterable[NetworkFlow]: ...


class EmptyPacketSource:
    """Safe placeholder that captures no traffic."""

    def collect(self) -> Iterable[NetworkFlow]:
        return ()

