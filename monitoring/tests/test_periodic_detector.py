"""Tests for the periodic-connection (timing) rule."""

from __future__ import annotations

import random

import pytest

from home_net_monitor.capture.packet import PacketInfo
from home_net_monitor.detection.periodic_detector import PeriodicConnectionDetector

PC, C2 = "192.168.56.1", "192.168.56.20"


def syn(t: float, sport: int, dport: int = 443, flags: str = "S") -> PacketInfo:
    return PacketInfo(t, PC, C2, sport, dport, "TCP", flags)


def feed(detector: PeriodicConnectionDetector, times: list[float], dport: int = 443) -> list:
    return [detector.observe(syn(t, 50000 + i, dport)) for i, t in enumerate(times)]


def test_regular_connections_alert_on_the_sixth() -> None:
    alerts = feed(PeriodicConnectionDetector(), [10.0 * i for i in range(8)])
    assert alerts[:5] == [None] * 5
    assert alerts[5]["kind"] == "periodic_beacon"
    assert alerts[5]["destination_port"] == 443
    assert alerts[5]["evidence"]["mean_interval_seconds"] == pytest.approx(10.0)
    assert alerts[6:] == [None, None]  # cooldown


def test_moderate_jitter_is_caught_but_large_jitter_is_not() -> None:
    rng = random.Random(1)

    def times(jitter: float) -> list[float]:
        t, out = 0.0, []
        for _ in range(6):
            out.append(t)
            t += 30 * (1 + rng.uniform(-jitter, jitter))
        return out

    assert any(feed(PeriodicConnectionDetector(), times(0.2)))
    # With +/-90% jitter the spread is far above the limit: a known blind spot.
    assert not any(feed(PeriodicConnectionDetector(), times(0.9)))


def test_irregular_or_fast_connections_do_not_alert() -> None:
    browsing = [0.0, 0.3, 0.4, 12.0, 12.1, 45.0, 46.0, 130.0]
    assert not any(feed(PeriodicConnectionDetector(), browsing))
    # Perfectly regular but every second: retries or polling, below the 5 s floor.
    assert not any(feed(PeriodicConnectionDetector(), [float(i) for i in range(10)]))


def test_retransmitted_syn_is_not_a_new_connection() -> None:
    detector = PeriodicConnectionDetector()
    alerts = []
    for i in range(6):
        alerts.append(detector.observe(syn(10.0 * i, 50000 + i)))
        alerts.append(detector.observe(syn(10.0 * i + 1, 50000 + i)))  # same port, 1 s later
    assert sum(alert is not None for alert in alerts) == 1


def test_syn_ack_packets_are_ignored() -> None:
    detector = PeriodicConnectionDetector()
    assert not any(detector.observe(syn(10.0 * i, 50000 + i, flags="SA")) for i in range(10))


def test_port_scan_does_not_look_periodic() -> None:
    detector = PeriodicConnectionDetector()
    # One SYN per port: every service sees a single connection.
    assert not any(detector.observe(syn(i * 0.01, 40000, 1000 + i)) for i in range(500))


def test_idle_services_are_forgotten() -> None:
    detector = PeriodicConnectionDetector(max_interval=60)
    feed(detector, [0.0, 10.0])
    detector.expire(now=500.0)
    assert len(detector._services) == 0
