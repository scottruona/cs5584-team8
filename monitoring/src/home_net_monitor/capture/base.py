"""Interface every packet source implements, plus an empty source for running without capture."""

from __future__ import annotations

from typing import Protocol

from home_net_monitor.capture.packet import PacketInfo


class PacketSource(Protocol):
    """Delivers captured packet headers to the monitoring service."""

    def start(self) -> None: ...

    def drain(self) -> list[PacketInfo]:
        """Return the packets captured since the previous call."""
        ...

    def status(self) -> str:
        """One of: ok, error, disabled, stopped (stopped on purpose at shutdown)."""
        ...

    def error(self) -> str | None: ...

    def dropped(self) -> int:
        """Packets discarded because the service fell behind, since the previous call."""
        ...

    def stop(self) -> None: ...


class EmptyPacketSource:
    """Safe placeholder that captures no traffic."""

    def start(self) -> None:
        pass

    def drain(self) -> list[PacketInfo]:
        return []

    def status(self) -> str:
        return "disabled"

    def error(self) -> str | None:
        return None

    def dropped(self) -> int:
        return 0

    def stop(self) -> None:
        pass
