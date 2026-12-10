"""Diagnostic 2 figure: periodic-rule false alarms vs. CV limit, and which bots are caught.

Usage (from monitoring/):
    python src/work/figures/periodic_tradeoff.py . OUT.png            # slide version
    python src/work/figures/periodic_tradeoff.py . OUT.png --report   # report version

Inputs:
- reports/replay_monday/alerts.jsonl and reports/replay_friday/alerts.jsonl, written by
  `python -m work.replay_pcap <CICIDS2017 PCAP> --out ../reports/replay_<day>` (run from src/).
- The jittered-beacon CVs in JITTER below (copied by hand, see the comment there).
"""

import argparse
import collections
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
parser.add_argument("root", type=Path, help="folder that holds reports/replay_<day>/")
parser.add_argument("out", type=Path, help="output PNG file")
parser.add_argument("--report", action="store_true", help="report version: no title, smaller canvas")
args = parser.parse_args()
ROOT, OUT = args.root, args.out
# CICIDS2017 Friday: ARES C2 server and the external attacker, from the dataset description
# (https://www.unb.ca/cic/datasets/ids-2017.html).
C2, ATT = "205.174.165.73", "172.16.0.1"


def load(day):
    svc, bots = collections.defaultdict(list), collections.defaultdict(list)
    for line in (ROOT / f"reports/replay_{day}/alerts.jsonl").open():
        a = json.loads(line)
        if a["kind"] != "periodic_beacon":
            continue
        ips = (a["source_ip"], a["destination_ip"])
        cv = a["evidence"]["interval_cv"]
        if C2 in ips:
            bots[a["source_ip"]].append(cv)
        elif ATT not in ips:
            svc[(a["source_ip"], a["destination_ip"], a.get("destination_port"))].append(cv)
    return svc, bots


mon, _ = load("monday")
_, bots = load("friday")
# Hardcoded: evidence.interval_cv of the periodic_beacon alert in
# 20261112-004733_beacon/engine_events.jsonl (jitter 0.3) and
# 20261112-005121_beacon/engine_events.jsonl (jitter 0.6).
# The packet-recorded reruns (20261116-224009 / -224412, same seed) give 0.1247 / 0.1933.
JITTER = {"±30%": 0.1246, "±60%": 0.1932}
# CV limits to compare; 0.2 is the engine default (PeriodicConnectionDetector max_cv in
# home_net_monitor/detection/periodic_detector.py).
TH = [0.001, 0.01, 0.05, 0.2]
fa = [sum(sum(c <= t for c in v) for v in mon.values()) for t in TH]
print(fa)  # Monday false alarms per CV limit; prints [169, 334, 507, 745]
# CV = std / mean of the gaps between check-ins; shown as "allowed timing variation".
LABELS = ["0.1%", "1%", "5%", "20%\n(current)"]

INK, INK2, GRID, SURF, BLUE = "#0b0b0b", "#52514e", "#e4e3df", "#ffffff", "#2a78d6"
GOOD, BAD = "#0a7d32", "#c62828"
plt.rcParams.update(
    {
        "font.family": ["Segoe UI", "Segoe UI Symbol"],
        "font.size": 13,
        "text.color": INK,
        "axes.labelcolor": INK2,
        "xtick.color": INK2,
        "ytick.color": INK2,
    }
)
if args.report:
    fig, ax = plt.subplots(figsize=(7.5, 4.6), dpi=300)
    fig.subplots_adjust(left=0.33, right=0.98, top=0.95, bottom=0.40)
else:
    fig, ax = plt.subplots(figsize=(11, 6.2), dpi=200)
    fig.subplots_adjust(left=0.25, right=0.98, top=0.86, bottom=0.30)
fig.patch.set_facecolor(SURF)
ax.set_facecolor(SURF)
x = range(len(TH))
ax.bar(x, fa, width=0.5, color=BLUE, zorder=2)
for i, v in enumerate(fa):
    ax.text(i, v + 12, f"{v}", ha="center", va="bottom", fontsize=16, fontweight="bold",
            color=INK)
ax.set_xticks(list(x))
ax.set_xticklabels(LABELS, fontsize=14)
ax.set_xlabel("Allowed variation in check-in timing", fontsize=13, labelpad=8)
ax.set_ylim(0, 850)
ax.set_yticks([0, 200, 400, 600, 800])
ax.set_ylabel("False alarms\n(one benign day)", fontsize=13)
if args.report:
    ax.yaxis.labelpad = 12  # keep the label clear of the tick numbers
ax.grid(True, axis="y", color=GRID, linewidth=0.8, zorder=0)
ax.set_axisbelow(True)
for side in ("top", "right", "left"):
    ax.spines[side].set_visible(False)
ax.spines["bottom"].set_color(GRID)
ax.tick_params(length=0)
ax.set_xlim(-0.5, 3.5)

# ARES hosts with at least one alert at or under each limit (5 of 5 at every limit).
bot_hits = [sum(any(c <= t for c in v) for v in bots.values()) for t in TH]
rows = [
    ("Bot with a fixed timer", [h == len(bots) for h in bot_hits]),
    ("Bot with random delay", [all(cv <= t for cv in JITTER.values()) for t in TH]),
]
xt = ax.get_xaxis_transform()
for r, (name, got) in enumerate(rows):
    y = (-0.41 - r * 0.15) if args.report else (-0.30 - r * 0.13)
    ax.text(-0.03, y, name, transform=ax.transAxes, ha="right", va="center",
            fontsize=13, color=INK)
    for i, ok in enumerate(got):
        ax.text(i, y, "✓ caught" if ok else "✗ missed", transform=xt, ha="center",
                va="center", fontsize=13.5, fontweight="bold",
                color=GOOD if ok else BAD, clip_on=False)

if not args.report:
    fig.text(0.02, 0.965, "Stricter rule: fewer false alarms, but bots with random delay escape",
             fontsize=18, fontweight="bold", va="top")
fig.savefig(OUT, facecolor=SURF)
