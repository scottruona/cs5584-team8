"""Rule-based beacon detection from connection timing.

A bot checks in with its C2 server on a timer, so its new TCP connections to the
same service start at nearly regular intervals. No single flow shows this, which
is why the per-flow Bot model cannot see it; this rule looks across connections.

The thresholds below were fixed before testing against the testbed beacon:
- min_connections=6 gives 5 intervals, the fewest for a stable spread estimate.
- max_cv=0.2: with uniform jitter of +/-j around the period, the long-run
  coefficient of variation is j/sqrt(3), about 0.17 at 30% jitter.
- mean interval 5 s to 1 h: faster repeats are usually retries or page loads;
  slower ones would need hours of history.

The window slides, so every new connection is another check of the last five
intervals. Five intervals give a noisy spread, so larger jitter is caught later
and only with some probability rather than never (testbed: +/-60% caught after
94 s). The same effect raises the false-alarm risk.

Known limits: TCP only; a beacon that keeps a single connection open is not
caught; and ordinary software that polls on a timer (update checks, telemetry)
looks the same, so false alarms must be measured on normal use before this is
trusted.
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
