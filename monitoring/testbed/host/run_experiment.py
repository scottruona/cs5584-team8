"""Run one testbed experiment end to end from the Windows host.

Creates testbed/runs/<id>/, records the setup, starts the engine (and optionally a packet
capture), runs the scenario (nmap scans from the VM, beacons to the VM, or normal PC
use), stops everything, and scores the result with score_experiment.py.
Saved paths are relative to monitoring/, so run folders hold no personal paths.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Self

from beacon_sim import append_jsonl, run_beacon
from score_experiment import to_markdown, write_results

MONITORING_ROOT = Path(__file__).resolve().parents[2]
TESTBED = MONITORING_ROOT / "testbed"
RUNS = TESTBED / "runs"
VM_IP = "192.168.56.20"
TIME_PORT = 18999
# P2 baseline model: recorded beside each flow for comparison, never alerted on.
P2_MODEL = MONITORING_ROOT / "model_artifacts" / "cicids2017_home_pc_decision_tree.joblib"
NEW_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


def rel(path: object) -> str:
    """A path as saved in run records: relative to monitoring/ when it is inside it."""
    try:
        return Path(path).resolve().relative_to(MONITORING_ROOT).as_posix()
    except ValueError:
        return str(path)


class Experiment:
    """One run folder: metadata.json, experiment.log and the recorded files."""

    def __init__(self, scenario: str, note: str) -> None:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.id = f"{stamp}_{scenario}"
        self.scenario = scenario
        self.dir = RUNS / self.id
        self.dir.mkdir(parents=True)
        self.metadata: dict[str, object] = {
            "experiment_id": self.id,
            "scenario": scenario,
            "note": note,
            "created_at": datetime.now(UTC).isoformat(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "git": git_state(),
            "command": sys.argv,
        }
        self.save_metadata()

    def log(self, message: str) -> None:
        line = f"{datetime.now().isoformat(timespec='seconds')} {message}"
        print(line, flush=True)
        with (self.dir / "experiment.log").open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")

    def save_metadata(self) -> None:
        (self.dir / "metadata.json").write_text(json.dumps(self.metadata, indent=2), "utf-8")


def git_state() -> dict[str, object]:
    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=MONITORING_ROOT, capture_output=True, text=True, check=False
        ).stdout.strip()

    return {
        "commit": git("rev-parse", "--short", "HEAD"),
        "branch": git("branch", "--show-current"),
        "uncommitted_changes": bool(git("status", "--porcelain", "--", ".")),
    }


def vagrant_command(remote: str) -> list[str]:
    return ["vagrant", "ssh", "-c", remote]


def require_vm_running() -> None:
    result = subprocess.run(
        ["vagrant", "status", "--machine-readable"],
        cwd=TESTBED,
        capture_output=True,
        text=True,
        check=False,
    )
    if ",state,running" not in result.stdout:
        raise SystemExit("The VM is not running. Run: cd testbed; vagrant up")


def stop_process(process: subprocess.Popen, exp: Experiment, name: str) -> None:
    if process.poll() is not None:
        exp.log(f"{name} had already exited with code {process.returncode}")
        return
    try:
        if os.name == "nt":
            process.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            process.terminate()
        process.wait(timeout=15)
        exp.log(f"{name} stopped")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        process.kill()
        process.wait()
        exp.log(f"{name} did not stop cleanly and was killed")


def start_engine(
    exp: Experiment, iface: str | None, engine_args: str, record_flows: bool
) -> tuple[subprocess.Popen, object]:
    command = [sys.executable, "-m", "home_net_monitor", "--record-dir", str(exp.dir)]
    if iface:
        command += ["--iface", iface]
    if record_flows:
        command.append("--record-flows")
        if P2_MODEL.is_file():
            command += ["--compare-model", str(P2_MODEL)]
        else:
            exp.log(f"P2 model not found at {rel(P2_MODEL)}; no comparison is recorded")
    command += shlex.split(engine_args, posix=False)
    saved = [rel(arg) if os.sep in arg else arg for arg in command[1:]]
    exp.metadata["engine_command"] = ["python", *saved]
    exp.save_metadata()
    env = {**os.environ, "PYTHONPATH": str(MONITORING_ROOT / "src")}
    stderr = (exp.dir / "engine_stderr.log").open("w", encoding="utf-8")
    process = subprocess.Popen(
        command,
        cwd=MONITORING_ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=stderr,
        creationflags=NEW_GROUP,
    )
    events = exp.dir / "engine_events.jsonl"
    deadline = time.time() + 60
    while not (events.is_file() and events.stat().st_size > 0):
        if process.poll() is not None:
            raise SystemExit(f"Engine exited early. See {exp.dir / 'engine_stderr.log'}")
        if time.time() > deadline:
            process.kill()
            raise SystemExit("Engine wrote no events within 60 seconds")
        time.sleep(0.5)
    exp.log(f"engine started, pid {process.pid}")
    return process, stderr


def start_capture(exp: Experiment, interface: str | None) -> subprocess.Popen | None:
    if interface is None:
        exp.log("no --pcap-iface given; packets are not being recorded")
        return None
    dumpcap = shutil.which("dumpcap") or r"C:\Program Files\Wireshark\dumpcap.exe"
    if not Path(dumpcap).is_file():
        raise SystemExit("dumpcap was not found. Install Wireshark or omit --pcap-iface")
    log = (exp.dir / "dumpcap.log").open("w", encoding="utf-8")
    process = subprocess.Popen(
        [dumpcap, "-i", interface, "-q", "-w", str(exp.dir / "capture.pcapng")],
        stdout=log,
        stderr=log,
        creationflags=NEW_GROUP,
    )
    time.sleep(2)
    if process.poll() is not None:
        raise SystemExit(f"dumpcap failed. See {exp.dir / 'dumpcap.log'}")
    exp.log(f"packet capture started on interface {interface}")
    return process


def sample_resources(pid: int, path: Path, stop: threading.Event, exp: Experiment) -> None:
    try:
        import psutil
    except ImportError:
        exp.log("psutil is not installed; CPU and memory are not being recorded")
        return
    # Every 5 s: engine CPU (share of the whole machine) and memory.
    # A venv python.exe on Windows is a launcher, so the engine itself is a child process.
    tracked: dict[int, psutil.Process] = {}
    try:
        root = psutil.Process(pid)
        while True:
            cpu, rss = 0.0, 0
            for process in [root, *root.children(recursive=True)]:
                known = tracked.setdefault(process.pid, process)
                try:
                    cpu += known.cpu_percent()
                    rss += known.memory_info().rss
                except psutil.Error:
                    continue
            if stop.wait(5):
                return
            if tracked and rss:
                record = {
                    "epoch": time.time(),
                    "cpu_percent_of_machine": cpu / psutil.cpu_count(),
                    "rss_mb": rss / 1e6,
                }
                append_jsonl(path, record)
    except psutil.Error:
        return


def measure_clock_offset(exp: Experiment) -> float:
    """Return host_time - vm_time using the HTTP round trip with the lowest delay."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = f"http://{VM_IP}:{TIME_PORT}/time"
    samples: list[tuple[float, float]] = []
    deadline = time.time() + 45
    while len(samples) < 5 and time.time() < deadline:
        try:
            before = time.time()
            body = opener.open(url, timeout=2).read()
            after = time.time()
            samples.append((after - before, (before + after) / 2 - json.loads(body)["epoch"]))
        except OSError:
            time.sleep(1)
    if not samples:
        raise SystemExit(f"Cannot reach the VM at {url}")
    round_trip, offset = min(samples)
    exp.metadata["clock_offset_seconds"] = offset
    exp.metadata["clock_round_trip_seconds"] = round_trip
    exp.save_metadata()
    exp.log(f"VM clock offset {offset:+.3f} s (round trip {round_trip * 1000:.1f} ms)")
    return offset


def start_vm_server(exp: Experiment, ports: list[int], duration: float) -> subprocess.Popen:
    port_text = " ".join(str(port) for port in [*ports, TIME_PORT])
    remote = (
        f"sudo python3 /vagrant/vm/c2_server.py --ports {port_text} --duration {duration:.0f} "
        f"--log /vagrant/runs/{exp.id}/c2_requests.jsonl"
    )
    log = (exp.dir / "c2_server.log").open("w", encoding="utf-8")
    return subprocess.Popen(
        vagrant_command(remote), cwd=TESTBED, stdout=log, stderr=log, creationflags=NEW_GROUP
    )


def stop_vm_server(process: subprocess.Popen, exp: Experiment) -> None:
    subprocess.run(
        vagrant_command("sudo pkill -f '[c]2_server.py' || true"),
        cwd=TESTBED,
        capture_output=True,
        check=False,
    )
    stop_process(process, exp, "VM server connection")


class Instruments:
    """Start the engine and optional capture, and always stop them afterwards."""

    def __init__(self, exp: Experiment, args: argparse.Namespace, record_flows: bool) -> None:
        self.exp, self.args, self.record_flows = exp, args, record_flows

    def __enter__(self) -> Self:
        self.capture = start_capture(self.exp, getattr(self.args, "pcap_iface", None))
        self.engine, self.stderr = start_engine(
            self.exp, self.args.iface, self.args.engine_args, self.record_flows
        )
        self.stop_sampling = threading.Event()
        self.sampler = threading.Thread(
            target=sample_resources,
            args=(self.engine.pid, self.exp.dir / "resources.jsonl", self.stop_sampling, self.exp),
            daemon=True,
        )
        self.sampler.start()
        time.sleep(self.args.settle)
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop_sampling.set()
        stop_process(self.engine, self.exp, "engine")
        self.stderr.close()
        if self.capture:
            stop_process(self.capture, self.exp, "packet capture")


def run_scan(exp: Experiment, args: argparse.Namespace) -> None:
    require_vm_running()
    clock_server = start_vm_server(exp, [], 40)
    try:
        measure_clock_offset(exp)
    finally:
        stop_vm_server(clock_server, exp)
    with Instruments(exp, args, record_flows=True):
        remote = (
            f"sudo python3 /vagrant/vm/run_scans.py --experiment-dir /vagrant/runs/{exp.id} "
            f"--repeat {args.repeat} --pause {args.pause} --top-ports {args.top_ports} "
            f"--scans {' '.join(args.scans)}"
        )
        exp.log(f"VM: {remote}")
        result = subprocess.run(vagrant_command(remote), cwd=TESTBED, check=False)
        exp.log(f"VM scan program exited with code {result.returncode}")
        time.sleep(args.settle)


def parse_size(text: str) -> tuple[int, int | None]:
    """'REQ:RESP' in bytes of filler; 'default' keeps the plain GET and short reply."""
    if text == "default":
        return 0, None
    request, _, response = text.partition(":")
    return int(request), int(response)


def run_beacons(exp: Experiment, args: argparse.Namespace) -> None:
    require_vm_running()
    sizes = [parse_size(text) for text in args.sizes]
    plan = [
        (port, size, i)
        for i in range(1, args.repeat + 1)
        for port in args.ports
        for size in sizes
    ]
    wait = args.count * args.interval * (1 + args.jitter)
    duration = len(plan) * (wait + args.pause) + 120
    server = start_vm_server(exp, args.ports, duration)
    try:
        measure_clock_offset(exp)
        with Instruments(exp, args, record_flows=True):
            for index, (port, (request, response), i) in enumerate(plan):
                name = f"beacon_{port}"
                if (request, response) != (0, None):
                    name += f"_req{request}_resp{response}"
                if args.jitter:
                    name += f"_jitter{args.jitter:g}"
                run_id = f"{name}_{i:02d}"
                record = run_beacon(
                    VM_IP,
                    port,
                    args.interval,
                    args.count,
                    run_id,
                    request_bytes=request,
                    response_bytes=response,
                    jitter=args.jitter,
                    seed=index,
                    scenario=name,
                )
                append_jsonl(exp.dir / "ground_truth.jsonl", record)
                exp.log(
                    f"[{index + 1}/{len(plan)}] {run_id} "
                    f"succeeded={record['checkins_succeeded']}/{record['checkins_sent']}"
                )
                if index < len(plan) - 1:
                    time.sleep(args.pause)
            time.sleep(args.settle)
    finally:
        stop_vm_server(server, exp)


def run_normal(exp: Experiment, args: argparse.Namespace) -> None:
    exp.log("Normal-use run: flows and packets are not saved. Turn off VPNs before starting.")
    with Instruments(exp, args, record_flows=False):
        start = time.time()
        deadline = start + args.minutes * 60
        try:
            while time.time() < deadline:
                time.sleep(min(5, max(deadline - time.time(), 0)))
        except KeyboardInterrupt:
            exp.log("stopped early with Ctrl+C")
        record = {
            "run_id": "normal_01",
            "scenario": "normal_use",
            "expected_kind": None,
            "clock": "host",
            "start_epoch": start,
            "end_epoch": time.time(),
            "exit_code": 0,
            "activity": args.activity,
        }
        append_jsonl(exp.dir / "ground_truth.jsonl", record)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--note", default="", help="Free text saved with the experiment")
    parser.add_argument(
        "--iface",
        help="Engine capture interface; names from: python -m home_net_monitor --list-ifaces",
    )
    parser.add_argument("--engine-args", default="", help="Other engine options, without spaces")
    parser.add_argument("--settle", type=float, default=15.0,
                        help="idle seconds before and after the scenario, so the engine is ready")
    commands = parser.add_subparsers(dest="scenario", required=True)

    scan = commands.add_parser("scan", help="nmap scans from the VM")
    scan.add_argument("--repeat", type=int, default=10, help="scans of each type")
    scan.add_argument("--pause", type=float, default=70.0,
                      help="seconds between scans; above the scan rule's 60 s cooldown")
    scan.add_argument("--top-ports", type=int, default=200, help="nmap --top-ports value")
    scan.add_argument("--scans", nargs="+", default=["syn", "connect"],
                      help="scan types to run: syn (-sS) and/or connect (-sT)")
    scan.add_argument("--pcap-iface", help="dumpcap interface number from: dumpcap -D")

    beacon = commands.add_parser("beacon", help="Periodic check-ins from this PC to the VM")
    beacon.add_argument("--repeat", type=int, default=5, help="runs per port and size")
    beacon.add_argument("--ports", type=int, nargs="+", default=[8080, 443],
                        help="VM ports to beacon to (8080 = the CICIDS2017 bot's port)")
    beacon.add_argument("--interval", type=float, default=10.0, help="seconds between check-ins")
    beacon.add_argument("--count", type=int, default=18, help="check-ins per run")
    beacon.add_argument(
        "--pause",
        type=float,
        default=310.0,
        help="Seconds between runs; below 300 the alert cooldowns hide later runs",
    )
    beacon.add_argument(
        "--sizes",
        nargs="+",
        default=["default"],
        help="Filler sizes as REQ:RESP bytes, e.g. 0:0 500:1000; 'default' is the plain GET",
    )
    beacon.add_argument("--jitter", type=float, default=0.0, help="Wait varies by +/- fraction")
    beacon.add_argument("--pcap-iface", help="dumpcap interface number from: dumpcap -D")

    normal = commands.add_parser("normal", help="Ordinary PC use; nothing but alerts is saved")
    normal.add_argument("--minutes", type=float, default=120.0,
                        help="how long to monitor; Ctrl+C ends early and still scores")
    normal.add_argument("--activity", default="", help="What you are doing, e.g. streaming")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    exp = Experiment(args.scenario, args.note)
    exp.log(f"results directory: {rel(exp.dir)}")
    runner = {"scan": run_scan, "beacon": run_beacons, "normal": run_normal}[args.scenario]
    try:
        runner(exp, args)
    finally:
        print()
        print(to_markdown(write_results(exp.dir)))
        exp.log(f"results written to {rel(exp.dir / 'results.md')}")


if __name__ == "__main__":
    main()
