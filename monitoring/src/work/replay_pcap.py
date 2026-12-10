"""Replay a capture file (e.g. a CICIDS2017 day) through the engine, offline at full speed.

Same detectors and settings as a live run; time comes from the packet timestamps.
A small built-in pcapng parser replaces Scapy because Scapy is too slow for 10 M
packets; --verify checks that both give the same header fields.

Writes to --out: alerts.jsonl, flows.csv (every flow with its Bot score, no payloads),
summary.json (counts).

Usage (from monitoring/src):
    python -m work.replay_pcap <file.pcap> --out ../reports/replay_friday
"""

from __future__ import annotations

import argparse
import csv
import json
import socket
import struct
import time
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from home_net_monitor.app import DEFAULT_BOT_MODEL, load_bot_detection
from home_net_monitor.capture.packet import PacketInfo
from home_net_monitor.detection.periodic_detector import PeriodicConnectionDetector
from home_net_monitor.detection.scan_detector import ScanDetector
from home_net_monitor.domain import Detection, NetworkFlow
from home_net_monitor.features.extractor import FeatureVector
from home_net_monitor.features.flow_features import FlowFeatureExtractor
from home_net_monitor.service.monitor import MonitoringService

_PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}
# Same letter order as Scapy's str(TCP.flags): bit 0 (FIN) first.
_FLAG_LETTERS = "FSRPAUECN"
_FLAG_STRINGS = [
    "".join(letter for bit, letter in enumerate(_FLAG_LETTERS) if value >> bit & 1)
    for value in range(512)
]
ETHERNET = 1


def parse_ethernet(timestamp: float, frame: bytes) -> PacketInfo | None:
    """Header fields of one Ethernet frame, matching packet_info_from_scapy.

    Returns None for frames without IPv4. Payload length comes from the IP total
    length, so Ethernet padding is not counted.
    """
    offset = 12
    ether_type = int.from_bytes(frame[offset : offset + 2], "big")
    while ether_type in (0x8100, 0x88A8):  # VLAN tags
        offset += 4
        ether_type = int.from_bytes(frame[offset : offset + 2], "big")
    offset += 2
    if ether_type != 0x0800 or len(frame) < offset + 20 or frame[offset] >> 4 != 4:
        return None
    ip_header = (frame[offset] & 0x0F) * 4
    ip_length, fragment, protocol = struct.unpack_from("!H2xH1xB", frame, offset + 2)
    is_first_fragment = fragment & 0x1FFF == 0
    source_ip = socket.inet_ntoa(frame[offset + 12 : offset + 16])
    destination_ip = socket.inet_ntoa(frame[offset + 16 : offset + 20])
    transport = offset + ip_header
    source_port = destination_port = 0
    flags = ""
    payload = max(ip_length - ip_header, 0)
    if is_first_fragment and protocol == 6 and len(frame) >= transport + 14:
        source_port, destination_port = struct.unpack_from("!HH", frame, transport)
        data_offset = frame[transport + 12] >> 4
        flags = _FLAG_STRINGS[(frame[transport + 12] & 1) << 8 | frame[transport + 13]]
        payload = max(ip_length - ip_header - data_offset * 4, 0)
    elif is_first_fragment and protocol == 17 and len(frame) >= transport + 4:
        source_port, destination_port = struct.unpack_from("!HH", frame, transport)
        payload = max(ip_length - ip_header - 8, 0)
    return PacketInfo(
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        protocol=_PROTOCOL_NAMES.get(protocol, str(protocol)),
        tcp_flags=flags,
        payload_bytes=payload,
    )


def read_frames(path: Path) -> Iterator[tuple[float, bytes]]:
    """Yield (timestamp, frame) for each Ethernet packet in a pcapng file."""
    with path.open("rb", buffering=16 * 1024 * 1024) as stream:
        endian = "<"
        interfaces: list[tuple[int, float]] = []  # (link type, seconds per tick)
        while header := stream.read(8):
            if len(header) < 8:
                break
            block_type = struct.unpack("<I", header[:4])[0]
            if block_type == 0x0A0D0D0A:  # section header: byte order may change
                magic = stream.read(4)
                endian = "<" if magic == b"\x4d\x3c\x2b\x1a" else ">"
                length = struct.unpack(endian + "I", header[4:])[0]
                stream.read(length - 12)
                interfaces = []
                continue
            block_type, length = struct.unpack(endian + "II", header)
            body = stream.read(length - 8)
            if block_type == 1:  # interface description
                link_type = struct.unpack_from(endian + "H", body, 0)[0]
                interfaces.append((link_type, _tick_seconds(body, endian)))
            elif block_type == 6:  # enhanced packet
                iface, high, low, captured = struct.unpack_from(endian + "IIII", body, 0)
                link_type, tick = interfaces[iface]
                if link_type == ETHERNET:
                    yield (high << 32 | low) * tick, body[20 : 20 + captured]
            elif block_type == 3:
                raise ValueError("simple packet blocks have no timestamps")


def _tick_seconds(body: bytes, endian: str) -> float:
    """Timestamp unit of an interface (if_tsresol option; microseconds by default)."""
    position = 8
    while position + 4 <= len(body) - 4:
        code, size = struct.unpack_from(endian + "HH", body, position)
        if code == 0:
            break
        if code == 9:
            value = body[position + 4]
            return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0 ** -value
        position += 4 + (size + 3) // 4 * 4
    return 1e-6


def verify(path: Path, limit: int) -> None:
    """Check the fast parser against the engine's Scapy conversion on the first packets."""
    from scapy.utils import PcapNgReader

    from home_net_monitor.capture.packet import packet_info_from_scapy

    mismatches = compared = 0
    fast = read_frames(path)
    with PcapNgReader(str(path)) as reader:
        for packet in reader:
            if compared >= limit:
                break
            timestamp, frame = next(fast)
            expected = packet_info_from_scapy(packet)
            actual = parse_ethernet(timestamp, frame)
            compared += 1
            same = expected == actual or (
                expected is not None
                and actual is not None
                and abs(expected.timestamp - actual.timestamp) < 1e-6
                and expected.__class__(**{**_fields(expected), "timestamp": 0})
                == actual.__class__(**{**_fields(actual), "timestamp": 0})
            )
            if not same:
                mismatches += 1
                if mismatches <= 5:
                    print(f"packet {compared}: scapy {expected}\n          fast  {actual}")
    print(f"compared {compared} packets, mismatches {mismatches}")


def _fields(info: PacketInfo) -> dict[str, Any]:
    return {name: getattr(info, name) for name in info.__slots__}


class _ReplaySource:
    """PacketSource that hands the service one batch of file packets per call."""

    def __init__(self) -> None:
        self.batch: list[PacketInfo] = []

    def start(self) -> None:
        pass

    def drain(self) -> list[PacketInfo]:
        batch, self.batch = self.batch, []
        return batch

    def status(self) -> str:
        return "ok"

    def error(self) -> str | None:
        return None

    def dropped(self) -> int:
        return 0

    def stop(self) -> None:
        pass


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.packet_time = 0.0

    def __call__(self) -> float:
        return self.now


class _Timed:
    """Wraps a per-packet detector to note the time of the packet being checked."""

    def __init__(self, inner: Any, clock: _Clock) -> None:
        self._inner = inner
        self._clock = clock

    def observe(self, packet: PacketInfo) -> dict[str, Any] | None:
        self._clock.packet_time = packet.timestamp
        return self._inner.observe(packet)

    def expire(self, now: float) -> None:
        self._inner.expire(now)


class _AlertSink:
    def __init__(self, path: Path, clock: _Clock) -> None:
        self._stream = path.open("w", encoding="utf-8")
        self._clock = clock
        self.counts: Counter[str] = Counter()

    def emit(self, event_type: str, payload: dict[str, Any]) -> None:
        if event_type != "threat.detected":
            return
        kind = payload["kind"]
        self.counts[kind] += 1
        evidence = payload.get("evidence", {})
        when = evidence.get("detected_time", self._clock.packet_time)
        record = {"capture_time": when, **payload}
        self._stream.write(json.dumps(record) + "\n")

    def close(self) -> None:
        self._stream.close()


FLOW_COLUMNS = [
    "start", "end", "source_ip", "source_port", "destination_ip", "destination_port",
    "protocol", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes", "end_reason",
    "label", "score",
]


class _FlowWriter:
    def __init__(self, path: Path) -> None:
        self._stream = path.open("w", encoding="utf-8", newline="")
        self._writer = csv.writer(self._stream)
        self._writer.writerow(FLOW_COLUMNS)
        self.end_reasons: Counter[str] = Counter()
        self.labels: Counter[str] = Counter()

    def record(
        self,
        flow: NetworkFlow,
        features: FeatureVector,
        detection: Detection,
        comparison: dict[str, Any] | None = None,
    ) -> None:
        self.end_reasons[flow.end_reason] += 1
        self.labels[detection.label] += 1
        self._writer.writerow([
            f"{flow.start_time:.6f}", f"{flow.start_time + flow.duration:.6f}",
            flow.source_ip, flow.source_port, flow.destination_ip, flow.destination_port,
            flow.protocol, flow.fwd_packets, flow.bwd_packets, flow.fwd_bytes, flow.bwd_bytes,
            flow.end_reason, detection.label, f"{detection.score:.4f}",
        ])

    def close(self) -> None:
        self._stream.close()


def replay(path: Path, out: Path, bot_model: Path, step_seconds: float = 5.0) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    clock = _Clock()
    source = _ReplaySource()
    detector, beacon, bot_status = load_bot_detection(bot_model)
    if beacon is None:
        raise SystemExit(f"Bot model not usable: {bot_status}")
    sink = _AlertSink(out / "alerts.jsonl", clock)
    flows = _FlowWriter(out / "flows.csv")
    service = MonitoringService(
        packet_source=source,
        feature_extractor=FlowFeatureExtractor(),
        detector=detector,
        event_sink=sink,
        interval_seconds=5.0,
        flow_recorder=flows,  # type: ignore[arg-type]
        scan_detector=_Timed(ScanDetector(), clock),  # type: ignore[arg-type]
        beacon_detector=beacon,
        periodic_detector=_Timed(PeriodicConnectionDetector(), clock),  # type: ignore[arg-type]
        clock=clock,
    )

    started = time.perf_counter()
    frames = non_ip = out_of_order = 0
    first = last = None
    batch_end = None
    for timestamp, frame in read_frames(path):
        frames += 1
        info = parse_ethernet(timestamp, frame)
        if info is None:
            non_ip += 1
            continue
        if first is None:
            first = last = timestamp
            batch_end = timestamp + step_seconds
        if timestamp < last:
            out_of_order += 1
        last = max(last, timestamp)
        if timestamp >= batch_end:
            clock.now = batch_end
            service.process_pending()
            batch_end = timestamp + step_seconds
        source.batch.append(info)
        if frames % 1_000_000 == 0:
            rate = frames / (time.perf_counter() - started)
            print(f"{frames:,} packets, {rate:,.0f}/s, alerts {dict(sink.counts)}", flush=True)
    clock.now = last or 0.0
    service.process_pending(final=True)
    sink.close()
    flows.close()

    summary = {
        "file": path.name,
        "bot_detection": bot_status,
        "frames": frames,
        "non_ipv4_frames": non_ip,
        "out_of_order_packets": out_of_order,
        "first_packet": first,
        "last_packet": last,
        "flows": sum(flows.end_reasons.values()),
        "flow_end_reasons": dict(flows.end_reasons),
        "flow_labels": dict(flows.labels),
        "alerts": dict(sink.counts),
        "seconds": round(time.perf_counter() - started, 1),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2), "utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("pcap", type=Path, help="pcapng capture file")
    parser.add_argument("--out", type=Path, help="output folder for alerts, flows and summary")
    parser.add_argument("--bot-model", type=Path, default=DEFAULT_BOT_MODEL,
                        help="Bot model file (default: model_artifacts/bot_rf_v1.joblib)")
    parser.add_argument(
        "--verify", type=int, metavar="N",
        help="Only compare the fast parser with Scapy on the first N packets",
    )
    args = parser.parse_args()
    if args.verify:
        verify(args.pcap, args.verify)
        return
    if args.out is None:
        parser.error("--out is required for a replay")
    print(json.dumps(replay(args.pcap, args.out, args.bot_model), indent=2))


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as error:
        raise SystemExit(
            f"Missing input: {error.filename or error}. Download the CICIDS2017 PCAP files first (see README, Full reproduction)."
        ) from None
