from __future__ import annotations

import argparse

from home_net_monitor.app import build_service


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Home Net Scan monitoring service")
    parser.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="Seconds between monitoring cycles (default: 5)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one monitoring cycle and exit",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.interval <= 0:
        raise SystemExit("--interval must be greater than zero")

    service = build_service(interval_seconds=args.interval)
    service.run(once=args.once)


if __name__ == "__main__":
    main()

