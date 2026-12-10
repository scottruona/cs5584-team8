"""Tests for packet parsing, flow building, the port-scan rule, and capture status."""

from __future__ import annotations

import io
import json

import pytest

from home_net_monitor.capture.flow_table import FlowTable
from home_net_monitor.capture.packet import PacketInfo, packet_info_from_scapy
from home_net_monitor.detection.detector import NoOpDetector
from home_net_monitor.detection.scan_detector import ScanDetector
from home_net_monitor.features.extractor import BasicFeatureExtractor
from home_net_monitor.service.events import JsonLineEventSink
from home_net_monitor.service.monitor import MonitoringService

ATTACKER = "192.168.56.20"
HOST = "192.168.56.1"


def syn(t: float, dport: int, src: str = ATTACKER, dst: str = HOST) -> PacketInfo:
    return PacketInfo(t, src, dst, 40000, dport, "TCP", "S", 0)


def tcp(t: float, src: str, sport: int, dst: str, dport: int, flags: str, payload: int = 0):
    return PacketInfo(t, src, dst, sport, dport, "TCP", flags, payload)


class FakeSource:
    def __init__(self, packets: list[PacketInfo]) -> None:
        self._packets = packets

    def start(self) -> None:
        pass

    def drain(self) -> list[PacketInfo]:
        packets, self._packets = self._packets, []
        return packets

    def status(self) -> str:
        return "ok"

    def error(self) -> str | None:
        return None

    def dropped(self) -> int:
        return 0

    def stop(self) -> None:
        pass


def test_payload_ignores_ethernet_padding() -> None:
    scapy = pytest.importorskip("scapy.all")
    frame = scapy.Ether(
        bytes(scapy.Ether() / scapy.IP(src=HOST, dst=ATTACKER) / scapy.TCP(flags="RA"))
        + b"\x00" * 6
    )
    frame.time = 100.0

    info = packet_info_from_scapy(frame)

    assert info is not None
    assert info.payload_bytes == 0
    assert info.tcp_flags == "RA"
    assert (info.source_ip, info.destination_ip) == (HOST, ATTACKER)


def test_first_fin_ends_flow_and_teardown_becomes_appendix_flow() -> None:
    # CICFlowMeter (CICIDS2017 version) ends a flow at the first FIN; the rest of
    # the teardown forms a separate two-packet flow.
    table = FlowTable()
    packets = [
        tcp(0.0, ATTACKER, 5000, HOST, 8080, "S"),
        tcp(0.1, HOST, 8080, ATTACKER, 5000, "SA"),
        tcp(0.2, ATTACKER, 5000, HOST, 8080, "PA", 100),
        tcp(0.5, HOST, 8080, ATTACKER, 5000, "PA", 300),
        tcp(0.6, HOST, 8080, ATTACKER, 5000, "FA"),
    ]
    finished = [flow for packet in packets for flow in table.add(packet)]

    (main,) = finished
    assert (main.source_ip, main.destination_port) == (ATTACKER, 8080)
    assert (main.fwd_packets, main.bwd_packets) == (2, 3)
    assert (main.fwd_bytes, main.bwd_bytes) == (100, 300)
    assert main.duration == pytest.approx(0.6)
    assert main.iat_max == pytest.approx(0.3)
    assert main.end_reason == "fin"

    # The client's FIN starts a new flow (a FIN on a new flow does not end it).
    assert table.add(tcp(0.7, ATTACKER, 5000, HOST, 8080, "FA")) == []
    assert table.add(tcp(0.8, HOST, 8080, ATTACKER, 5000, "A")) == []
    (appendix,) = table.flush()
    assert (appendix.fwd_packets, appendix.bwd_packets) == (1, 1)
    assert appendix.byte_count == 0
    assert appendix.source_ip == ATTACKER


def test_rst_does_not_end_flow() -> None:
    table = FlowTable()
    assert table.add(syn(0.0, 22)) == []
    assert table.add(tcp(0.01, HOST, 22, ATTACKER, 40000, "RA")) == []
    assert len(table) == 1
    (flow,) = table.flush()
    assert (flow.fwd_packets, flow.bwd_packets) == (1, 1)


def test_flow_ends_after_active_timeout() -> None:
    table = FlowTable(active_timeout=120.0)
    table.add(syn(0.0, 22))

    assert table.expire(now=120.0) == []
    (flow,) = table.expire(now=120.5)
    assert flow.packet_count == 1
    assert flow.end_reason == "timeout"


def test_packet_after_timeout_starts_new_flow() -> None:
    table = FlowTable(active_timeout=120.0)
    table.add(syn(0.0, 22))
    (old,) = table.add(syn(121.0, 22))
    assert old.end_reason == "timeout"
    assert len(table) == 1


def test_scan_detector_alerts_once_per_cooldown() -> None:
    detector = ScanDetector(window_seconds=30, port_threshold=20, cooldown_seconds=60)

    alerts = [detector.observe(syn(i * 0.01, 1000 + i)) for i in range(100)]
    fired = [alert for alert in alerts if alert is not None]

    assert len(fired) == 1
    assert alerts[19] is not None
    assert fired[0]["kind"] == "port_scan"
    assert fired[0]["source_ip"] == ATTACKER
    assert fired[0]["evidence"]["distinct_ports"] == 20

    # A second scan 70 s later (the experiment's pause) is a new alert.
    later = [detector.observe(syn(70 + i * 0.01, 1000 + i)) for i in range(30)]
    assert sum(alert is not None for alert in later) == 1


def test_scan_detector_ignores_normal_traffic() -> None:
    # Many connections to the same port, slow probes, and SYN-ACK replies.
    same_port, slow, replies = ScanDetector(), ScanDetector(), ScanDetector()

    alerts = [same_port.observe(syn(i * 0.1, 443)) for i in range(200)]
    alerts += [slow.observe(syn(i * 2.0, 2000 + i)) for i in range(40)]
    alerts += [
        replies.observe(tcp(i * 0.01, HOST, 3000 + i, ATTACKER, 40000, "SA")) for i in range(50)
    ]

    assert not any(alerts)


class _FakeSniffer:
    def __init__(self) -> None:
        self.exception = None
        self.running = True
        self.thread = self

    def is_alive(self) -> bool:
        return self.running

    def stop(self, join: bool = True) -> None:
        self.running = False


def _live_source_with(sniffer: _FakeSniffer):
    from home_net_monitor.capture.live_source import LivePacketSource

    source = LivePacketSource.__new__(LivePacketSource)
    source._sniffer, source._stopped = sniffer, False
    return source


def test_live_source_reports_stopped_not_error_after_shutdown() -> None:
    source = _live_source_with(_FakeSniffer())
    assert source.status() == "ok"

    source.stop()

    assert source.status() == "stopped"


def test_live_source_keeps_error_when_capture_died_before_shutdown() -> None:
    sniffer = _FakeSniffer()
    source = _live_source_with(sniffer)
    sniffer.running = False

    source.stop()

    assert source.status() == "error"


def test_service_emits_scan_alert_and_counts_flows() -> None:
    stream = io.StringIO()
    packets = [syn(1000 + i * 0.01, 1 + i) for i in range(25)]
    service = MonitoringService(
        packet_source=FakeSource(packets),
        feature_extractor=BasicFeatureExtractor(),
        detector=NoOpDetector(),
        event_sink=JsonLineEventSink(stream),
        interval_seconds=0.01,
    )

    service.run(once=True)

    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert [event["type"] for event in events] == [
        "service.started",
        "threat.detected",
        "monitoring.heartbeat",
        "service.stopped",
    ]
    assert events[1]["payload"]["kind"] == "port_scan"
    heartbeat = events[2]["payload"]
    assert heartbeat["packets_seen"] == 25
    assert heartbeat["flows_processed"] == 25
    assert heartbeat["capture_status"] == "ok"
