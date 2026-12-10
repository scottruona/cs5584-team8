"""Periodic-connection rule: new connections to one service at regular intervals.

A bot checks in with its C2 server on a timer. No single flow shows this, so the
rule looks across connections. Thresholds were set before testing:
- min_connections=6: 5 intervals, the fewest that give a usable spread (CV).
- max_cv=0.2 (CV = std / mean of the intervals): a timer with +/-30% random delay
  has a CV of about 0.17.
- mean interval 5 s to 1 h: faster repeats are retries or page loads; slower ones
  would need hours of history.
Limits: TCP only; ordinary software that polls on a timer looks the same, which is
the main source of false alarms.
"""

from __future__ import annotations

import statistics
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any

from home_net_monitor.capture.packet import PacketInfo

ServiceKey = tuple[str, str, int]


@dataclass
class _Connections:
    starts: deque[tuple[float, int]]
    last_alert: float | None = None
    source_ports: set[int] = field(default_factory=set)


class PeriodicConnectionDetector:
    """Alert when the last min_connections connections to one service are evenly spaced.

    cooldown_seconds stops repeat alerts for the same service; max_keys caps memory.
    """

    def __init__(
        self,
        min_connections: int = 6,
        max_cv: float = 0.2,
        min_interval: float = 5.0,
        max_interval: float = 3600.0,
        cooldown_seconds: float = 300.0,
        max_keys: int = 50_000,
    ) -> None:
        if min_connections < 3:
            raise ValueError("min_connections must be at least 3")
        self._min_connections = min_connections
        self._max_cv = max_cv
        self._min_interval = min_interval
        self._max_interval = max_interval
        self._cooldown = cooldown_seconds
        self._max_keys = max_keys
        self._services: OrderedDict[ServiceKey, _Connections] = OrderedDict()

    def observe(self, packet: PacketInfo) -> dict[str, Any] | None:
        if not packet.is_syn_probe:
            return None
        key = (packet.source_ip, packet.destination_ip, packet.destination_port)
        state = self._services.get(key)
        if state is None:
            if len(self._services) >= self._max_keys:
                self._services.popitem(last=False)
            state = _Connections(starts=deque(maxlen=self._min_connections))
            self._services[key] = state
        else:
            self._services.move_to_end(key)
        # A repeated SYN from the same source port is a retransmission, not a new connection.
        if packet.source_port in state.source_ports:
            return None
        if len(state.starts) == state.starts.maxlen:
            _, oldest_port = state.starts[0]
            state.source_ports.discard(oldest_port)
        state.starts.append((packet.timestamp, packet.source_port))
        state.source_ports.add(packet.source_port)
        return self._check(key, state, packet.timestamp)

    def _check(self, key: ServiceKey, state: _Connections, now: float) -> dict[str, Any] | None:
        if len(state.starts) < self._min_connections:
            return None
        if state.last_alert is not None and now - state.last_alert < self._cooldown:
            return None
        times = [start for start, _ in state.starts]
        intervals = [later - earlier for earlier, later in pairwise(times)]
        mean = statistics.fmean(intervals)
        if not self._min_interval <= mean <= self._max_interval:
            return None
        cv = statistics.pstdev(intervals) / mean
        if cv > self._max_cv:
            return None
        state.last_alert = now
        source, destination, port = key
        return {
            "kind": "periodic_beacon",
            "source_ip": source,
            "destination_ip": destination,
            "destination_port": port,
            "summary": (
                f"{source} opened {len(times)} connections to {destination}:{port} "
                f"about every {mean:.1f} s"
            ),
            "evidence": {
                "connections": len(times),
                "mean_interval_seconds": round(mean, 3),
                "interval_cv": round(cv, 4),
                "max_cv": self._max_cv,
            },
        }

    def expire(self, now: float) -> None:
        """Forget services with no new connection for twice the longest interval."""
        cutoff = now - 2 * self._max_interval
        # Services are kept in order of last activity, so stale ones are at the front.
        while self._services:
            key, state = next(iter(self._services.items()))
            if state.starts[-1][0] >= cutoff:
                break
            del self._services[key]
