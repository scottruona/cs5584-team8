"""Readable console view of the monitoring engine, for demos and screen recordings.

The engine prints one JSON event per line, which is hard to follow on screen. This
viewer starts the engine as a child process and shows what it is doing:

- a status line on every heartbeat (PROTECTED / NOT PROTECTED),
- each finished flow with the Bot model's score against its threshold,
- alerts as colored boxes (port scan and botnet beacon as threats, periodic
  connections as "needs review").

It does not change the engine. Flow lines come from the engine's own flow record
(--record-flows), which holds header statistics only, never packet contents. That
record goes to a temporary folder that is deleted when the viewer exits, unless
--record-dir is given.

    python -m work.live_view --iface "Ethernet 2"
    python -m work.live_view --iface "Ethernet 2" --ip 192.168.56.20
    python -m work.live_view --from-record testbed/runs/<run> --speed 20

Stop with Ctrl+C: the engine shuts down cleanly and the view ends on NOT PROTECTED.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

SRC_DIR = Path(__file__).resolve().parents[1]

# ---------------------------------------------------------------- styling

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[38;5;196m"
ORANGE = "\033[38;5;208m"
YELLOW = "\033[38;5;220m"
GREEN = "\033[38;5;46m"
CYAN = "\033[38;5;51m"
GRAY = "\033[38;5;245m"
WHITE = "\033[38;5;255m"
BG_RED = "\033[48;5;160m"
BG_GREEN = "\033[48;5;28m"
BG_ORANGE = "\033[48;5;166m"

_use_color = True


def paint(text: str, *styles: str) -> str:
    if not _use_color or not styles:
        return text
    return "".join(styles) + text + RESET


def enable_console() -> None:
    """Make Windows consoles understand ANSI colors and print UTF-8."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except (AttributeError, OSError):
            pass


def width() -> int:
    return max(60, min(110, shutil.get_terminal_size((100, 30)).columns - 2))


def clock(epoch: float | None = None) -> str:
    return datetime.fromtimestamp(epoch or time.time()).strftime("%H:%M:%S")


def out(line: str = "") -> None:
    print(line, flush=True)


# ---------------------------------------------------------------- rendering

ALERT_STYLES = {
    "port_scan": ("THREAT", "PORT SCAN", RED, BG_RED),
    "botnet_beacon": ("THREAT", "BOTNET BEACON (ML)", RED, BG_RED),
    "periodic_beacon": ("NEEDS REVIEW", "PERIODIC CONNECTIONS", ORANGE, BG_ORANGE),
}


class Renderer:
    def __init__(self, max_flows: int, show_empty: bool, ips: set[str]) -> None:
        self.max_flows = max_flows
        self.show_empty = show_empty
        self.ips = ips
        self.protected: bool | None = None
        self._shown = 0
        self._hidden = 0
        self._empty = 0

    # -- engine lifecycle

    def started(self, payload: dict[str, Any], iface: str | None, when: float) -> None:
        w = width()
        out(paint("━" * w, CYAN))
        out(
            paint("  HOME NET SCAN · monitoring engine", BOLD, WHITE)
            + paint(f"   {clock(when)}", GRAY)
        )
        if iface:
            out(paint(f"  interface      {iface}", GRAY))
        out(paint("  scan rule      enabled (≥20 ports in 30 s)", GRAY))
        out(paint(f"  bot model      {payload.get('bot_detection', '?')}", GRAY))
        out(paint(f"  periodic rule  {payload.get('periodic_detection', '?')}", GRAY))
        out(paint(f"  heartbeat      every {payload.get('interval_seconds', '?')} s", GRAY))
        out(paint("━" * w, CYAN))

    def heartbeat(self, payload: dict[str, Any], when: float) -> None:
        self._flush_hidden()
        status = payload.get("capture_status", "?")
        ok = status == "ok"
        if ok and self.protected is False:
            out(paint(f"  {clock(when)}  capture is running again", GREEN))
        self.protected = ok
        badge = (
            paint(" ● PROTECTED ", BOLD, WHITE, BG_GREEN)
            if ok
            else paint(" ✖ NOT PROTECTED ", BOLD, WHITE, BG_RED)
        )
        dropped = payload.get("packets_dropped", 0)
        stats = (
            f"capture {status} · packets {payload.get('packets_seen', 0)}"
            f" · flows {payload.get('flows_processed', 0)}"
            f" · active {payload.get('active_flows', 0)}"
        )
        drop = f" · dropped {dropped}"
        threats = payload.get("threats_detected", 0)
        line = (
            paint(f"  {clock(when)}  ", GRAY)
            + badge
            + paint(f"  {stats}", GRAY)
            + paint(drop, YELLOW if dropped else GRAY)
        )
        if threats:
            line += paint(f" · alerts {threats}", RED, BOLD)
        out(line)
        self._shown = 0

    def not_protected(self, reason: str, when: float | None = None) -> None:
        self._flush_hidden()
        self.protected = False
        out(
            paint(f"  {clock(when)}  ", GRAY)
            + paint(" ✖ NOT PROTECTED ", BOLD, WHITE, BG_RED)
            + paint(f"  {reason}", RED, BOLD)
        )

    def stopped(self, when: float) -> None:
        self.not_protected("monitoring engine stopped", when)

    def engine_text(self, line: str) -> None:
        line = line.rstrip()
        if line:
            out(paint(f"  engine │ {line}", YELLOW))

    # -- flows and alerts

    def flow(self, record: dict[str, Any]) -> None:
        flow = record.get("flow", {})
        if self.ips and not {flow.get("source_ip"), flow.get("destination_ip")} & self.ips:
            return
        detection = record.get("detection", {})
        label = detection.get("label", "?")
        # One-packet flows, scan probes and the FIN/ACK tails that CICFlowMeter's flow
        # rules split off carry no payload; they are counted instead of listed.
        empty = label == "too_short" or (flow.get("fwd_bytes", 0) + flow.get("bwd_bytes", 0) == 0)
        if empty and not self.show_empty:
            self._empty += 1
            return
        if self._shown >= self.max_flows:
            self._hidden += 1
            return
        self._shown += 1

        when = record.get("epoch")
        pair = (
            f"{flow.get('source_ip')}:{flow.get('source_port')} → "
            f"{flow.get('destination_ip')}:{flow.get('destination_port')}"
        )
        size = (
            f"{flow.get('fwd_packets', 0)}/{flow.get('bwd_packets', 0)} pkts "
            f"{flow.get('fwd_bytes', 0)}/{flow.get('bwd_bytes', 0)} B "
            f"{flow.get('duration', 0.0):.2f} s"
        )
        if label == "too_short":
            verdict = paint("1 packet · not scored", GRAY)
        else:
            score = float(detection.get("score", 0.0))
            threshold = (detection.get("details") or {}).get("threshold")
            if threshold is None:
                verdict = paint(f"{label}", GRAY)
            else:
                suspicious = bool(detection.get("threat"))
                sign = ">" if suspicious else "≤"
                verdict = paint(f"Bot RF {score:.3f} {sign} {threshold:.3f}  ", WHITE) + (
                    paint("suspicious", YELLOW, BOLD) if suspicious else paint("benign", GREEN)
                )
        out(
            paint(f"  {clock(when)}  ", GRAY)
            + paint("flow ", DIM)
            + paint(f"{pair:<44}", CYAN)
            + paint(f" {size:<28} ", GRAY)
            + verdict
        )

    def alert(self, payload: dict[str, Any], when: float) -> None:
        self._flush_hidden()
        kind = payload.get("kind", "unknown")
        level, title, color, background = ALERT_STYLES.get(
            kind, ("ALERT", kind.upper(), YELLOW, BG_ORANGE)
        )
        w = width()
        head = f" {level} · {title} "
        out(
            paint("  ┏", color)
            + paint(head, BOLD, WHITE, background)
            + paint("━" * (w - len(head) - 3), color)
        )
        out(
            paint("  ┃ ", color)
            + paint(clock(when), GRAY)
            + "  "
            + paint(payload.get("summary", ""), BOLD, WHITE)
        )
        for detail in alert_details(kind, payload.get("evidence") or {}):
            out(paint("  ┃ ", color) + paint(detail, WHITE))
        out(paint("  ┗" + "━" * (w - 3), color))

    def _flush_hidden(self) -> None:
        parts = []
        if self._hidden:
            parts.append(f"{self._hidden} more flows not shown")
        if self._empty:
            parts.append(f"{self._empty} flows without payload")
        if parts:
            out(paint("            … " + " · ".join(parts), GRAY))
        self._hidden = 0
        self._empty = 0


def alert_details(kind: str, evidence: dict[str, Any]) -> list[str]:
    if kind == "port_scan":
        ports = ", ".join(str(p) for p in evidence.get("sample_ports", []))
        lines = [
            f"distinct ports {evidence.get('distinct_ports')} (rule: ≥{evidence.get('port_threshold')} in {evidence.get('window_seconds')} s)"
        ]
        if ports:
            lines.append(f"sample ports   {ports} …")
        first, found = evidence.get("first_probe_time"), evidence.get("detected_time")
        if isinstance(first, (int, float)) and isinstance(found, (int, float)):
            lines.append(f"detected       {found - first:.1f} s after the first probe")
        return lines
    if kind == "botnet_beacon":
        return [
            (
                f"suspicious flows {evidence.get('suspicious_flows')} to the same service"
                f" (rule: ≥{evidence.get('flow_threshold')} in {evidence.get('window_seconds')} s)"
            ),
            f"mean Bot RF score {float(evidence.get('mean_score', 0.0)):.3f} · model {evidence.get('model')}",
        ]
    if kind == "periodic_beacon":
        return [
            (
                f"connections {evidence.get('connections')} · every {evidence.get('mean_interval_seconds')} s"
                f" · interval CV {evidence.get('interval_cv')} (rule: ≤{evidence.get('max_cv')})"
            ),
            "regular timing: could be a bot check-in or a benign polling service",
        ]
    return [json.dumps(evidence)[:200]]


def render_event(renderer: Renderer, event: dict[str, Any], iface: str | None, when: float) -> None:
    kind = event.get("type")
    payload = event.get("payload") or {}
    if kind == "service.started":
        renderer.started(payload, iface, when)
    elif kind == "monitoring.heartbeat":
        renderer.heartbeat(payload, when)
    elif kind == "threat.detected":
        renderer.alert(payload, when)
    elif kind == "capture.error":
        renderer.not_protected(f"capture error: {payload.get('message', '')}", when)
    elif kind == "service.stopped":
        renderer.stopped(when)


# ---------------------------------------------------------------- live mode


class FlowTail:
    """Read lines appended to flows.jsonl, keeping any half-written last line."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._offset = 0
        self._partial = b""

    def read(self) -> Iterator[dict[str, Any]]:
        try:
            with self._path.open("rb") as stream:
                stream.seek(self._offset)
                data = stream.read()
                self._offset = stream.tell()
        except FileNotFoundError:
            return
        data = self._partial + data
        *lines, self._partial = data.split(b"\n")
        for line in lines:
            try:
                yield json.loads(line)
            except ValueError:
                continue


def pump(stream: Any, tag: str, sink: queue.Queue[tuple[str, str]]) -> None:
    for line in stream:
        sink.put((tag, line))
    sink.put((tag, ""))


def engine_command(args: argparse.Namespace, record_dir: Path) -> list[str]:
    command = [
        sys.executable,
        "-u",
        "-m",
        "home_net_monitor",
        "--interval",
        str(args.interval),
        "--iface",
        args.iface,
        "--record-dir",
        str(record_dir),
        "--record-flows",
    ]
    if args.no_periodic:
        command.append("--no-periodic")
    return command


def engine_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(SRC_DIR), env.get("PYTHONPATH")]))
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    return env


def run_live(args: argparse.Namespace, renderer: Renderer) -> int:
    temporary = args.record_dir is None
    record_dir = Path(tempfile.mkdtemp(prefix="live_view_")) if temporary else args.record_dir
    process = subprocess.Popen(
        engine_command(args, record_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=engine_env(),
    )
    lines: queue.Queue[tuple[str, str]] = queue.Queue()
    for stream, tag in ((process.stdout, "out"), (process.stderr, "err")):
        threading.Thread(target=pump, args=(stream, tag, lines), daemon=True).start()

    flows = FlowTail(record_dir / "flows.jsonl")
    watchdog = max(15.0, 3 * args.interval)
    last_heartbeat = time.time()
    stalled = False
    stopped_seen = False
    stopping_since: float | None = None
    last_error = ""
    open_streams = 2

    try:
        while True:
            try:
                while True:
                    tag, line = lines.get(timeout=0.2)
                    if line == "":
                        open_streams -= 1
                        continue
                    if tag == "err":
                        last_error = line.strip() or last_error
                        renderer.engine_text(line)
                        continue
                    try:
                        event = json.loads(line)
                    except ValueError:
                        renderer.engine_text(line)
                        continue
                    if event.get("type") == "monitoring.heartbeat":
                        # Show flows that ended before this heartbeat first.
                        for record in flows.read():
                            renderer.flow(record)
                        last_heartbeat = time.time()
                        stalled = False
                    if event.get("type") == "service.stopped":
                        stopped_seen = True
                    render_event(renderer, event, args.iface, time.time())
            except queue.Empty:
                pass
            except KeyboardInterrupt:
                # Ctrl+C reaches the engine too (same console); let it shut down cleanly.
                stopping_since = stopping_since or time.time()
                continue

            for record in flows.read():
                renderer.flow(record)

            if process.poll() is not None and open_streams <= 0:
                break
            now = time.time()
            if stopping_since is None and not stalled and now - last_heartbeat > watchdog:
                stalled = True
                renderer.not_protected(f"no heartbeat for {now - last_heartbeat:.0f} s")
            if stopping_since is not None and now - stopping_since > 10:
                process.terminate()
                stopping_since = now
    except KeyboardInterrupt:
        process.terminate()
    finally:
        code = process.wait()
        if not stopped_seen:
            reason = f"engine exited (code {code})"
            if last_error:
                reason += ": " + last_error.split(". ")[0][:100]
            renderer.not_protected(reason)
        if temporary:
            shutil.rmtree(record_dir, ignore_errors=True)
    return code


# ---------------------------------------------------------------- replay mode


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def run_record(args: argparse.Namespace, renderer: Renderer) -> int:
    """Replay a saved run (engine_events.jsonl and flows.jsonl) through the view."""
    folder: Path = args.from_record
    items: list[tuple[float, int, str, dict[str, Any]]] = []
    for event in read_jsonl(folder / "engine_events.jsonl"):
        # Flows are recorded just before the heartbeat that counts them.
        order = 1 if event.get("type") == "monitoring.heartbeat" else 0
        items.append((event["epoch"], order, "event", event))
    for record in read_jsonl(folder / "flows.jsonl"):
        items.append((record["epoch"], 0, "flow", record))
    if not items:
        raise SystemExit(f"no engine_events.jsonl or flows.jsonl in {folder}")
    items.sort(key=lambda item: (item[0], item[1]))

    previous = items[0][0]
    for epoch, _, kind, item in items:
        if args.speed > 0:
            time.sleep(min(2.0, max(0.0, epoch - previous) / args.speed))
        previous = epoch
        if kind == "flow":
            renderer.flow(item)
        else:
            render_event(renderer, item, None, epoch)
    return 0


# ---------------------------------------------------------------- entry point


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Readable console view of the monitoring engine")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--iface", help='Capture interface, e.g. "Wi-Fi" (see --list-ifaces)')
    source.add_argument(
        "--from-record", type=Path, help="Replay a saved run folder instead of capturing"
    )
    source.add_argument("--list-ifaces", action="store_true", help="Print interface names and exit")
    parser.add_argument(
        "--interval", type=float, default=5.0, help="Heartbeat seconds (default: 5)"
    )
    parser.add_argument("--no-periodic", action="store_true", help="Turn off the periodic rule")
    parser.add_argument(
        "--ip", action="append", default=[], help="Show only flows with this IP (repeatable)"
    )
    parser.add_argument(
        "--max-flows", type=int, default=8, help="Flow lines shown per heartbeat (default: 8)"
    )
    parser.add_argument(
        "--show-empty",
        action="store_true",
        help="Also list flows without payload (scan probes, FIN tails)",
    )
    parser.add_argument(
        "--record-dir",
        type=Path,
        help="Keep the engine's records here instead of a temporary folder that is deleted on exit",
    )
    parser.add_argument(
        "--speed", type=float, default=10.0, help="Replay speed for --from-record (0 = no wait)"
    )
    parser.add_argument("--no-color", action="store_true", help="Plain text output")
    return parser.parse_args()


def main() -> None:
    global _use_color
    args = parse_args()
    enable_console()
    if hasattr(signal, "SIGBREAK"):
        # Ctrl+Break stops the view like Ctrl+C (the engine handles both).
        signal.signal(signal.SIGBREAK, signal.default_int_handler)
    _use_color = not args.no_color

    if args.list_ifaces:
        command = [sys.executable, "-m", "home_net_monitor", "--list-ifaces"]
        raise SystemExit(subprocess.call(command, env=engine_env()))

    renderer = Renderer(args.max_flows, args.show_empty, set(args.ip))
    if args.from_record:
        raise SystemExit(run_record(args, renderer))
    raise SystemExit(run_live(args, renderer))


if __name__ == "__main__":
    main()
