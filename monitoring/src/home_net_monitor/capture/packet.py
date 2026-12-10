"""Turns a captured packet into the few header fields the engine uses."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class PacketInfo:
    """Header fields kept from one captured packet. Packet contents are never kept."""

    timestamp: float
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    tcp_flags: str = ""
    payload_bytes: int = 0

    @property
    def is_syn_probe(self) -> bool:
        """A TCP connection attempt: SYN set and ACK not set."""
        return self.protocol == "TCP" and "S" in self.tcp_flags and "A" not in self.tcp_flags


_PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


def packet_info_from_scapy(packet: Any) -> PacketInfo | None:
    """Convert a Scapy packet to PacketInfo. Returns None for non-IPv4 packets.

    The payload length is computed from the IP total length, not the frame length,
    so Ethernet padding on short frames is not counted as payload.
    """
    from scapy.layers.inet import IP, TCP, UDP

    if IP not in packet:
        return None
    ip = packet[IP]
    ip_header = ip.ihl * 4
    ip_length = ip.len if ip.len is not None else len(ip)
    is_first_fragment = ip.frag == 0
    source_port = destination_port = 0
    flags = ""
    payload = max(ip_length - ip_header, 0)

    if is_first_fragment and TCP in ip:
        tcp = ip[TCP]
        source_port, destination_port = tcp.sport, tcp.dport
        flags = str(tcp.flags)
        payload = max(ip_length - ip_header - tcp.dataofs * 4, 0)
    elif is_first_fragment and UDP in ip:
        udp = ip[UDP]
        source_port, destination_port = udp.sport, udp.dport
        payload = max(ip_length - ip_header - 8, 0)

    return PacketInfo(
        timestamp=float(packet.time),
        source_ip=ip.src,
        destination_ip=ip.dst,
        source_port=source_port,
        destination_port=destination_port,
        protocol=_PROTOCOL_NAMES.get(ip.proto, str(ip.proto)),
        tcp_flags=flags,
        payload_bytes=payload,
    )
