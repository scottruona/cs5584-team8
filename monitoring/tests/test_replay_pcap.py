"""Tests that the fast pcapng parser matches the engine's Scapy parsing."""

from __future__ import annotations

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Raw

from home_net_monitor.capture.packet import packet_info_from_scapy
from work.replay_pcap import parse_ethernet

FRAMES = [
    Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=80, flags="S"),
    Ether() / IP() / TCP(flags="SA", options=[("MSS", 1460)]) / Raw(b"x" * 30),
    Ether() / IP() / TCP(flags="FPA") / Raw(b"hello"),
    Ether() / IP() / UDP(sport=53, dport=5353) / Raw(b"abc"),
    Ether() / Dot1Q(vlan=5) / IP() / TCP(flags="R"),
    Ether() / IP(flags="MF", frag=0) / TCP(flags="A") / Raw(b"y" * 8),
    Ether() / IP(frag=100, proto=6) / Raw(b"z" * 16),
    Ether() / IP() / TCP(flags="A"),  # 54 bytes: padded to 60 on the wire
]


@pytest.mark.parametrize("packet", FRAMES, ids=range(len(FRAMES)))
def test_fast_parser_matches_the_engine_scapy_conversion(packet) -> None:
    frame = bytes(packet).ljust(60, b"\x00")
    rebuilt = Ether(frame)
    rebuilt.time = 1000.5

    assert parse_ethernet(1000.5, frame) == packet_info_from_scapy(rebuilt)


def test_non_ip_frames_are_skipped() -> None:
    assert parse_ethernet(0.0, bytes(Ether() / ARP())) is None
