"""Live capture from a network adapter with Scapy and Npcap."""

from __future__ import annotations

import contextlib
import threading
from collections import deque
from typing import Any

from home_net_monitor.capture.packet import PacketInfo, packet_info_from_scapy


def list_interfaces() -> list[tuple[str, str, str]]:
    """Return (name, description, IPv4 address) for each capture interface."""
    from scapy.all import conf

    return [(i.name, i.description, i.ip or "") for i in conf.ifaces.values()]


def _interface_exists(name: str) -> bool:
    return any(name in (i[0], i[1]) for i in list_interfaces())


class LivePacketSource:
    """Capture packets in a background thread and keep only their header fields.

    The capture filter is "ip", so only IPv4 is seen. If processing falls behind,
    packets beyond max_queue are dropped and counted (heartbeat packets_dropped).
    Losses inside Npcap itself are not visible here.
    """

    # 200,000 packets is about 30 s at the highest rate measured on a home PC (7,400/s).
    def __init__(self, iface: str, max_queue: int = 200_000) -> None:
        if not _interface_exists(iface):
            names = ", ".join(f'"{name}"' for name, _, _ in list_interfaces())
            raise ValueError(f'Unknown interface "{iface}". Available: {names}')
        self._iface = iface
        self._max_queue = max_queue
        self._queue: deque[PacketInfo] = deque()
        self._lock = threading.Lock()
        self._dropped = 0
        self._sniffer: Any = None
        self._stopped = False

    def start(self) -> None:
        from scapy.all import AsyncSniffer

        self._sniffer = AsyncSniffer(
            iface=self._iface, filter="ip", prn=self._on_packet, store=False
        )
        self._sniffer.start()

    def _on_packet(self, packet: Any) -> None:
        info = packet_info_from_scapy(packet)
        if info is None:
            return
        with self._lock:
            if len(self._queue) >= self._max_queue:
                self._dropped += 1
            else:
                self._queue.append(info)

    def drain(self) -> list[PacketInfo]:
        with self._lock:
            packets = list(self._queue)
            self._queue.clear()
        return packets

    def dropped(self) -> int:
        with self._lock:
            count, self._dropped = self._dropped, 0
        return count

    def status(self) -> str:
        if self._sniffer is None:
            return "disabled"
        if self._stopped:
            return "stopped"
        thread = self._sniffer.thread
        if self._sniffer.exception is not None or thread is None or not thread.is_alive():
            return "error"
        return "ok"

    def error(self) -> str | None:
        if self._sniffer is None or self._sniffer.exception is None:
            return None
        return str(self._sniffer.exception)

    def stop(self) -> None:
        if self._sniffer is None:
            return
        # Checked first: a capture that already failed must still be reported as an error.
        if self.status() == "ok":
            self._stopped = True
        if not self._sniffer.running:
            return
        # A capture that already failed can raise again here; shutdown must continue.
        with contextlib.suppress(Exception):
            self._sniffer.stop(join=True)
