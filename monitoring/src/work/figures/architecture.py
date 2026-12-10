"""Architecture figure of the monitoring engine.

Usage (from monitoring/):
    python src/work/figures/architecture.py OUT.png            # slide version (13 in wide)
    python src/work/figures/architecture.py OUT.png --report   # report version, no title

Takes no input files: the numbers in the boxes are engine defaults, and the comment
above each box names where the value comes from.
"""

import argparse

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
parser.add_argument("out", help="output PNG file")
parser.add_argument("--report", action="store_true", help="report version: no title, larger text")
args = parser.parse_args()
OUT = args.out
R = args.report
F = 1.2 if R else 1.0  # text scale
TOP = 57 if R else 66  # the report version has no title row
BOTTOM = 4 if R else 0  # and no empty strip under the engine box
RIGHT = 136 if R else 130  # room for the wider app boxes
# Boxes whose text would overflow at the larger report text size get wider:
# (x, width) of the adapter, the Bot RF box and the app column.
ADAPTER = (1, 18) if R else (2, 15)
BOT = (76, 19) if R else (77, 16)
APPS = (117, 18) if R else (117, 12)
INK, INK2, LINE, SURF = "#0b0b0b", "#52514e", "#8a8984", "#ffffff"
FILL = "#eef4fc"      # engine parts
FILL_ML = "#e8f1fb"
EDGE = "#2a78d6"
FILL_IO = "#f4f3f0"   # outside the engine
EDGE_IO = "#a3a29c"
plt.rcParams.update({"font.family": ["Segoe UI", "Segoe UI Symbol"], "text.color": INK})

fig = plt.figure(figsize=(13, 6.6 * (TOP - BOTTOM) / 66 * 130 / RIGHT), dpi=200)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, RIGHT)
ax.set_ylim(BOTTOM, TOP)
ax.axis("off")
fig.patch.set_facecolor(SURF)


def box(x, y, w, h, title, sub="", fill=FILL, edge=EDGE, bold=True, size=12.5):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2",
                                fc=fill, ec=edge, lw=1.6))
    ty = y + h / 2 + (1.6 * F if sub else 0)
    ax.text(x + w / 2, ty, title, ha="center", va="center", fontsize=size * F,
            fontweight="bold" if bold else "normal")
    if sub:
        ax.text(x + w / 2, y + h / 2 - 2.0 * F, sub, ha="center", va="center",
                fontsize=10.2 * F, color=INK2, linespacing=1.3)


def arrow(x1, y1, x2, y2, label="", lx=None, ly=None, rad=0.0, scale=None):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=14,
                                 color=LINE, lw=1.5, connectionstyle=f"arc3,rad={rad}"))
    if label:
        ax.text(lx if lx is not None else (x1 + x2) / 2, ly if ly is not None else (y1 + y2) / 2 + 1.4,
                label, ha="center", va="bottom", fontsize=9.8 * (scale or F), color=INK2)


# Title
if not args.report:
    ax.text(2, 63.5, "Monitoring engine: three detectors in parallel, one event stream",
            fontsize=18, fontweight="bold", va="top")

# Engine boundary
ax.add_patch(FancyBboxPatch((24, 6), 72, 50, boxstyle="round,pad=0,rounding_size=2",
                            fc="none", ec=EDGE, lw=1.2, ls=(0, (4, 3))))
ax.text(26, 54, "Python engine on the protected PC", fontsize=11 * F, color=EDGE, va="center",
        fontweight="bold")

# Input
box(ADAPTER[0], 26, ADAPTER[1], 12, "Network adapter", "Wi-Fi / Ethernet", fill=FILL_IO,
    edge=EDGE_IO, size=12)
box(27, 26, 17, 12, "Capture", "Npcap + Scapy\nheader fields only")
arrow(sum(ADAPTER), 32, 27, 32, "packets", lx=21.6 if R else 20.5, ly=33.0,
      scale=1.0)  # the gap between the adapter and the engine box is narrow

# Per-packet detectors (top)
# ScanDetector defaults in detection/scan_detector.py: port_threshold=20, window_seconds=30.0
box(52, 42, 21, 9.5, "Port-scan rule", "≥ 20 ports in 30 s")
# PeriodicConnectionDetector defaults in detection/periodic_detector.py:
# min_connections=6, max_cv=0.2
box(52, 29.8 if R else 30.5, 21, 11 if R else 9.5, "Periodic rule", "≥ 6 connections\ninterval CV ≤ 0.2")
# Flow path (bottom)
# FlowTable in capture/flow_table.py (first FIN ends a flow, active_timeout=120.0);
# 10 features = FEATURE_NAMES in features/flow_features.py
box(52, 9, 21, 15, "Flow table", "CICFlowMeter rules\n(FIN ends, 120 s timeout)\n10 features")
# Score threshold: final_model.threshold = 0.1014 in reports/bot_rf_v1.json (written by
# `python -m work.train_bot`). Repeat rule: BeaconDetector defaults in
# detection/bot_detector.py: min_flows=5, window_seconds=300.0
box(BOT[0], 9, BOT[1], 15, "Bot RF + repeat", "bot_rf_v1, score > 0.10\n≥ 5 suspicious flows\nto one service in 5 min")

arrow(44, 35, 52, 46.5, rad=-0.15)
arrow(44, 32, 52, 35.2)
arrow(44, 29, 52, 17, rad=0.15)
ax.text(35.5, 40.5, "every packet", fontsize=9.8 * F, color=INK2, ha="center")
ax.text(35.5, 23.0, "finished flows", fontsize=9.8 * F, color=INK2, ha="center")
arrow(73, 16.5, BOT[0], 16.5)

# Event stream
# The command-line engine prints JSON lines (JsonLineEventSink in service/events.py); the
# Qt app passes its own EventSink and gets the same events as Qt signals (qt/pages/monitor.py).
box(100, 26, 14, 12, "Event stream", "JSON lines (CLI)\nQt signals (app)", fill=FILL_IO,
    edge=EDGE_IO)
arrow(73, 46.5, 100, 35.5, rad=-0.1)
arrow(73, 35.2, 100, 32)
arrow(sum(BOT), 16.5, 100, 28.5, rad=0.15)
ax.text(87, 38.6, "threat.detected", fontsize=9.8 * F, color=INK2, ha="center", va="center")
# Heartbeat: build_service(interval_seconds=5.0) in home_net_monitor/app.py
ax.text(109 if R else 107, 24.5, "+ heartbeat every 5 s\n+ capture.error, stopped", fontsize=9.8 * F, color=INK2,
        ha="center", va="top")

# Consumers
# Qt app (qt/pages/monitor.py): runs the engine in a worker thread and appends every
# event to a log view.
box(APPS[0] - 1, 27, APPS[1] + 1.5, 10, "Qt app", "runs the engine,\nshows events",
    fill=FILL_IO, edge=EDGE_IO, size=11.5)
box(APPS[0], 42, APPS[1], 10, "Console view", "demo (live_view)", fill=FILL_IO, edge=EDGE_IO,
    size=11.5)
# 7 settings read by run_checks() in qt/config_scripts/config_check.py: network profile,
# firewall, Remote Desktop, LLMNR, and 3 Microsoft Defender settings.
box(APPS[0], 9, APPS[1], 12, "Config check", "PowerShell,\nread-only, 7 items", fill=FILL_IO, edge=EDGE_IO,
    size=11.5)
arrow(114, 35, 117, 47)
arrow(114, 32, 117, 32)
apps_mid = APPS[0] + APPS[1] / 2
arrow(apps_mid, 21, apps_mid, 27)  # config check feeds the app

fig.savefig(OUT, facecolor=SURF)
