"""How likely the periodic rule catches a beacon with random jitter, and how soon.

A beacon waits interval * (1 + U(-j, +j)) between check-ins, the same model as
testbed/host/beacon_sim.py. Each simulated beacon is fed, one connection at a time,
to the engine's own PeriodicConnectionDetector with its default settings, and the
number of check-ins until the first alert is recorded.

The rule tests only the last 5 intervals and slides by one connection each time, so
a large jitter is not missed for sure; it is caught later and with some probability.
This explains why the testbed beacon with +/-60% jitter was still caught.

Run from monitoring/src: python -m work.jitter_sim
"""

from __future__ import annotations

import argparse
import random

from home_net_monitor.capture.packet import PacketInfo
from home_net_monitor.detection.periodic_detector import PeriodicConnectionDetector


def checkins_until_alert(jitter: float, interval: float, max_checkins: int, rng: random.Random) -> int | None:
    detector = PeriodicConnectionDetector()
    now = 0.0
    for n in range(1, max_checkins + 1):
        syn = PacketInfo(now, "10.0.0.2", "10.0.0.1", 40000 + n, 443, "TCP", "S")
        if detector.observe(syn) is not None:
            return n
        now += interval * (1 + rng.uniform(-jitter, jitter))
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--trials", type=int, default=20_000)
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--jitter", type=float, nargs="+", default=[0.3, 0.6, 0.9])
    parser.add_argument("--checkins", type=int, nargs="+", default=[6, 18],
                        help="report the share caught within this many check-ins")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    horizon = max(args.checkins)
    print(f"{args.trials} beacons per jitter, every {args.interval} s, default rule settings")
    print("jitter | " + " | ".join(f"caught within {n} check-ins" for n in args.checkins))
    for jitter in args.jitter:
        firsts = [checkins_until_alert(jitter, args.interval, horizon, rng) for _ in range(args.trials)]
        shares = [sum(f is not None and f <= n for f in firsts) / args.trials for n in args.checkins]
        print(f"+/-{jitter:.0%} | " + " | ".join(f"{s:.1%}" for s in shares))


if __name__ == "__main__":
    main()
