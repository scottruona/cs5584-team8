"""Report figure: the two behavior rules on one recorded live run each.

(a) First nmap SYN scan of samples/testbed_runs/20261111-235513_scan: distinct ports probed
    since nmap started, and the moment the scan rule alerted.
(b) The +/-30% beacon of samples/testbed_runs/20261112-004733_beacon: each check-in on a
    time line, the intervals of the first six, and the moment the periodic rule alerted.

Usage (from monitoring/):
    python src/work/figures/rule_timelines.py samples/testbed_runs OUT.png

Drawn at its printed size (3.5 in, one IEEE column).
"""

import argparse
import json
import statistics
from itertools import pairwise
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
parser.add_argument("runs", type=Path, help="folder with the recorded testbed runs")
parser.add_argument("out", type=Path, help="output PNG file")
args = parser.parse_args()

SCAN_RUN = args.runs / "20261111-235513_scan"
BEACON_RUN = args.runs / "20261112-004733_beacon"
C2_PORT = 443  # beacon_sim.py target port in this run


def read(path):
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream]


def alerts(run, kind):
    return [e["payload"] for e in read(run / "engine_events.jsonl")
            if e["type"] == "threat.detected" and e["payload"]["kind"] == kind]


# (a) scan: the first nmap run, timed from nmap's start as score_experiment.py does
# (VM start time + measured VM clock offset), and the first alert after it.
meta = json.loads((SCAN_RUN / "metadata.json").read_text(encoding="utf-8"))
first_run = read(SCAN_RUN / "ground_truth.jsonl")[0]
t0 = first_run["start_epoch"] + meta["clock_offset_seconds"]
scan_events = [e for e in read(SCAN_RUN / "engine_events.jsonl")
               if e["type"] == "threat.detected" and e["payload"]["kind"] == "port_scan"]
scan_alert = scan_events[0]["payload"]
t_alert = scan_events[0]["epoch"] - t0
flows = [r["flow"] for r in read(SCAN_RUN / "flows.jsonl")]
probes = sorted((f["start_time"] - t0, f["destination_port"]) for f in flows
                if 0 <= f["start_time"] - t0 <= 10 and f["source_ip"] == scan_alert["source_ip"])
seen, xs, ys = set(), [0.0], [0]
for t, port in probes:
    if port not in seen:
        seen.add(port)
        xs.append(t)
        ys.append(len(seen))
print(f"scan: {len(seen)} distinct ports by {xs[-1]:.2f} s; alert at {t_alert:.2f} s after nmap started")

# (b) beacon: one connection per source port (the engine splits each into two flows at FIN).
flows = [r["flow"] for r in read(BEACON_RUN / "flows.jsonl")]
starts = {}
for f in flows:
    if f["destination_port"] == C2_PORT:
        starts[f["source_port"]] = min(f["start_time"], starts.get(f["source_port"], f["start_time"]))
times = sorted(starts.values())
b0 = times[0]
times = [t - b0 for t in times]
gaps = [b - a for a, b in pairwise(times[:6])]
mean, cv = statistics.fmean(gaps), statistics.pstdev(gaps) / statistics.fmean(gaps)
beacon_alert = alerts(BEACON_RUN, "periodic_beacon")[0]
print(f"beacon: {len(times)} check-ins; first 6 mean {mean:.2f} s, CV {cv:.4f} "
      f"(engine: {beacon_alert['evidence']['mean_interval_seconds']}, "
      f"{beacon_alert['evidence']['interval_cv']})")

INK, INK2, GRID, SURF = "#0b0b0b", "#52514e", "#e4e3df", "#ffffff"
BLUE, RED = "#2a78d6", "#c62828"
plt.rcParams.update({
    "font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 6.4, "text.color": INK,
    "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "axes.edgecolor": GRID, "axes.linewidth": 0.6,
})
fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(3.5, 3.0), dpi=600,
                               gridspec_kw={"height_ratios": [1.5, 1]})
fig.patch.set_facecolor(SURF)
fig.subplots_adjust(left=0.13, right=0.97, top=0.95, bottom=0.10, hspace=0.62)

# (a)
ax1.step(xs, ys, where="post", color=BLUE, lw=1.2)
ax1.axhline(20, color=INK2, lw=0.6, ls=(0, (3, 2)))
ax1.text(xs[-1] + 0.05, 20 + 6, "threshold: 20 ports in 30 s", ha="right", va="bottom",
         color=INK2, fontsize=6)
ax1.axvline(t_alert, color=RED, lw=0.8)
ax1.text(t_alert + 0.08, 120, f"scan alert\n{t_alert:.1f} s after\nnmap started", color=INK,
         fontsize=6, va="center", ha="left", linespacing=1.2)
ax1.set_xlim(0, xs[-1] + 0.1)
ax1.set_ylim(0, 215)
ax1.set_yticks([0, 20, 100, 200])
ax1.set_xlabel("seconds since nmap started", fontsize=6.2, labelpad=1.5)
ax1.set_ylabel("distinct ports", fontsize=6.2, labelpad=2)
ax1.set_title("(a) Port-scan rule on a live nmap SYN scan", fontsize=6.8, loc="left",
              fontweight="bold", pad=3)
ax1.grid(True, axis="y", color=GRID, lw=0.5)
ax1.set_axisbelow(True)
ax1.tick_params(length=0, pad=1.5)
for side in ("top", "right", "left"):
    ax1.spines[side].set_visible(False)

# (b)
ax2.vlines(times, 0, 1, color=BLUE, lw=1.0)
for a, b, g in zip(times[:5], times[1:6], gaps):
    ax2.annotate("", xy=(b, 1.25), xytext=(a, 1.25),
                 arrowprops={"arrowstyle": "<->", "color": INK2, "lw": 0.5,
                             "shrinkA": 0, "shrinkB": 0})
    ax2.text((a + b) / 2, 1.38, f"{g:.1f}", ha="center", va="bottom", fontsize=5.6, color=INK2)
t_b = None
for e in read(BEACON_RUN / "engine_events.jsonl"):
    if e["type"] == "threat.detected" and e["payload"]["kind"] == "periodic_beacon":
        t_b = e["epoch"] - b0
        break
ax2.axvline(t_b, color=RED, lw=0.8, ymax=0.62)
ax2.text(t_b + 3, 1.55, f"periodic alert at the 6th check-in:\nmean {mean:.1f} s, CV {cv:.2f} ≤ 0.2",
         fontsize=6, va="center", ha="left", linespacing=1.2)
ax2.set_xlim(-3, times[-1] + 5)
ax2.set_ylim(0, 2.0)
ax2.set_yticks([])
ax2.set_xlabel("seconds since the first check-in", fontsize=6.2, labelpad=1.5)
ax2.set_title("(b) Periodic rule on a live beacon, 10 s ±30% delay", fontsize=6.8,
              loc="left", fontweight="bold", pad=3)
ax2.tick_params(length=0, pad=1.5)
for side in ("top", "right", "left"):
    ax2.spines[side].set_visible(False)

fig.savefig(args.out, facecolor=SURF)
