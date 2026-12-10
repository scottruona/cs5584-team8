"""Command-line entry point: python -m home_net_monitor --iface "Wi-Fi"."""

from __future__ import annotations

import argparse
from pathlib import Path

from home_net_monitor.app import DEFAULT_BOT_MODEL, build_service


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Home Net Scan monitoring service")
    parser.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="Seconds between heartbeat events (default: 5)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one monitoring cycle and exit",
    )
    parser.add_argument(
        "--iface",
        default=None,
        help='Capture interface name, e.g. "Wi-Fi". Without it nothing is captured.',
    )
    parser.add_argument(
        "--list-ifaces",
        action="store_true",
        help="Print capture interface names and exit",
    )
    parser.add_argument(
        "--bot-model",
        type=Path,
        default=DEFAULT_BOT_MODEL,
        help="Bot model file from work.train_bot (default: model_artifacts/bot_rf_v1.joblib)",
    )
    parser.add_argument(
        "--no-bot",
        action="store_true",
        help="Turn off Bot detection and run port scan detection only",
    )
    parser.add_argument(
        "--no-periodic",
        action="store_true",
        help="Turn off the connection-timing beacon rule",
    )
    parser.add_argument(
        "--compare-model",
        type=Path,
        default=None,
        help="P2 model file whose verdicts are added to flows.jsonl for comparison only. "
        "Needs --record-flows.",
    )
    parser.add_argument(
        "--record-dir",
        type=Path,
        default=None,
        help="Directory where engine events are saved for later analysis",
    )
    parser.add_argument(
        "--record-flows",
        action="store_true",
        help="Also save each flow's headers and verdict. Do not use during personal PC use.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.list_ifaces:
        from home_net_monitor.capture.live_source import list_interfaces

        for name, description, ip in list_interfaces():
            print(f"{name}\t{ip or '-'}\t{description}")
        return

    if args.interval <= 0:
        raise SystemExit("--interval must be greater than zero")

    if args.record_flows and args.record_dir is None:
        raise SystemExit("--record-flows requires --record-dir")

    try:
        service = build_service(
            interval_seconds=args.interval,
            record_dir=args.record_dir,
            record_flows=args.record_flows,
            iface=args.iface,
            bot_model=None if args.no_bot else args.bot_model,
            periodic=not args.no_periodic,
            compare_model=args.compare_model,
        )
    except ValueError as error:
        raise SystemExit(str(error)) from error
    service.run(once=args.once)


if __name__ == "__main__":
    main()
