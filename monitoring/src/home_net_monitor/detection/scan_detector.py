"""Port-scan rule: many different ports tried on one host in a short time."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any

from home_net_monitor.capture.packet import PacketInfo

Pair = tuple[str, str]


@dataclass
class _PairWindow:
    probes: deque[tuple[float, int]] = field(default_factory=deque)
    ports: Counter[int] = field(default_factory=Counter)

    def add(self, timestamp: float, port: int) -> None:
        self.probes.append((timestamp, port))
        self.ports[port] += 1

    def prune(self, cutoff: float) -> None:
        while self.probes and self.probes[0][0] < cutoff:
            _, port = self.probes.popleft()
            self.ports[port] -= 1
            if self.ports[port] == 0:
                del self.ports[port]


class ScanDetector:
    """Alert when one source sends connection attempts (SYN without ACK) to at least
    port_threshold different ports of one host within window_seconds.

    Checked on every packet, so a scan is reported within seconds instead of
    waiting for flows to end. Defaults (20 ports in 30 s) gave 0 alerts on a full
    benign CICIDS2017 day (Monday) and caught all live nmap scans.
    cooldown_seconds stops one scan from raising an alert per packet.
    Covers TCP SYN and connect scans; UDP scans are not covered.
    """

    def __init__(
        self,
        window_seconds: float = 30.0,
        port_threshold: int = 20,
        cooldown_seconds: float = 60.0,
    ) -> None:
        self._window = window_seconds
        self._threshold = port_threshold
        self._cooldown = cooldown_seconds
        self._pairs: dict[Pair, _PairWindow] = {}
        self._last_alert: dict[Pair, float] = {}

    def observe(self, packet: PacketInfo) -> dict[str, Any] | None:
        """Return an alert payload if this packet completes a scan pattern."""
        if not packet.is_syn_probe:
            return None
        pair = (packet.source_ip, packet.destination_ip)
        window = self._pairs.setdefault(pair, _PairWindow())
        window.add(packet.timestamp, packet.destination_port)
        window.prune(packet.timestamp - self._window)

        distinct = len(window.ports)
        if distinct < self._threshold:
            return None
        last = self._last_alert.get(pair)
        if last is not None and packet.timestamp - last < self._cooldown:
            return None
        self._last_alert[pair] = packet.timestamp
        return {
            "kind": "port_scan",
            "source_ip": packet.source_ip,
            "destination_ip": packet.destination_ip,
            "summary": (
                f"{packet.source_ip} tried {distinct} different ports on "
                f"{packet.destination_ip} within {self._window:.0f} seconds"
            ),
            "evidence": {
                "distinct_ports": distinct,
                "window_seconds": self._window,
                "port_threshold": self._threshold,
                "sample_ports": sorted(window.ports)[:10],
                "first_probe_time": window.probes[0][0],
                "detected_time": packet.timestamp,
            },
        }

    def expire(self, now: float) -> None:
        """Forget pairs with no recent probes so memory stays bounded."""
        for pair, window in list(self._pairs.items()):
            window.prune(now - self._window)
            if not window.probes:
                del self._pairs[pair]
        for pair, last in list(self._last_alert.items()):
            if now - last >= self._cooldown:
                del self._last_alert[pair]
