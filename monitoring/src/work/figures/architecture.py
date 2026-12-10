"""Architecture figure of the monitoring engine.

Usage (from monitoring/): python src/work/figures/architecture.py OUT.png

Takes no input files. The numbers in the boxes are hardcoded copies of engine settings;
each comment below names where the value comes from.
"""

import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = sys.argv[1]
INK, INK2, LINE, SURF = "#0b0b0b", "#52514e", "#8a8984", "#ffffff"
FILL = "#eef4fc"      # engine parts
FILL_ML = "#e8f1fb"
EDGE = "#2a78d6"
FILL_IO = "#f4f3f0"   # outside the engine
EDGE_IO = "#a3a29c"
plt.rcParams.update({"font.family": ["Segoe UI", "Segoe UI Symbol"], "text.color": INK})

fig = plt.figure(figsize=(13, 6.6), dpi=200)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, 130)
ax.set_ylim(0, 66)
ax.axis("off")
fig.patch.set_facecolor(SURF)


def box(x, y, w, h, title, sub="", fill=FILL, edge=EDGE, bold=True, size=12.5):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2",
                                fc=fill, ec=edge, lw=1.6))
    ty = y + h / 2 + (1.6 if sub else 0)
    ax.text(x + w / 2, ty, title, ha="center", va="center", fontsize=size,
            fontweight="bold" if bold else "normal")
    if sub:
        ax.text(x + w / 2, y + h / 2 - 2.0, sub, ha="center", va="center", fontsize=10.2,
                color=INK2, linespacing=1.3)


def arrow(x1, y1, x2, y2, label="", lx=None, ly=None, rad=0.0):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=14,
                                 color=LINE, lw=1.5, connectionstyle=f"arc3,rad={rad}"))
    if label:
        ax.text(lx if lx is not None else (x1 + x2) / 2, ly if ly is not None else (y1 + y2) / 2 + 1.4,
                label, ha="center", va="bottom", fontsize=9.8, color=INK2)


# Title
ax.text(2, 63.5, "Monitoring engine: three detectors in parallel, one event stream",
        fontsize=18, fontweight="bold", va="top")

# Engine boundary
ax.add_patch(FancyBboxPatch((24, 6), 72, 50, boxstyle="round,pad=0,rounding_size=2",
                            fc="none", ec=EDGE, lw=1.2, ls=(0, (4, 3))))
ax.text(26, 54, "Python engine on the protected PC", fontsize=11, color=EDGE, va="center",
        fontweight="bold")

# Input
box(2, 26, 15, 12, "Network adapter", "Wi-Fi / Ethernet", fill=FILL_IO, edge=EDGE_IO, size=12)
box(27, 26, 17, 12, "Capture", "Npcap + Scapy\nheader fields only")
arrow(17, 32, 27, 32, "packets", lx=20.5, ly=33.0)

# Per-packet detectors (top)
# ScanDetector defaults in detection/scan_detector.py: port_threshold=20, window_seconds=30.0
box(52, 42, 21, 9.5, "Port-scan rule", "≥ 20 ports in 30 s")
# PeriodicConnectionDetector defaults in detection/periodic_detector.py:
# min_connections=6, max_cv=0.2
box(52, 30.5, 21, 9.5, "Periodic rule", "≥ 6 connections\ninterval CV ≤ 0.2")
# Flow path (bottom)
# FlowTable in capture/flow_table.py (first FIN ends a flow, active_timeout=120.0);
# 10 features = FEATURE_NAMES in features/flow_features.py
box(52, 9, 21, 15, "Flow table", "CICFlowMeter rules\n(FIN ends, 120 s timeout)\n10 features")
# Score threshold: final_model.threshold = 0.1014 in reports/bot_rf_v1.json (written by
# `python -m work.train_bot`). Repeat rule: BeaconDetector defaults in
# detection/bot_detector.py: min_flows=5, window_seconds=300.0
box(77, 9, 16, 15, "Bot RF + repeat", "bot_rf_v1, score > 0.10\n≥ 5 suspicious flows\nto one service in 5 min")

arrow(44, 35, 52, 46.5, rad=-0.15)
arrow(44, 32, 52, 35.2)
arrow(44, 29, 52, 17, rad=0.15)
ax.text(35.5, 40.5, "every packet", fontsize=9.8, color=INK2, ha="center")
ax.text(35.5, 23.0, "finished flows", fontsize=9.8, color=INK2, ha="center")
arrow(73, 16.5, 77, 16.5)

# Event stream
box(100, 26, 14, 12, "Event stream", "JSON lines, stdout", fill=FILL_IO, edge=EDGE_IO)
arrow(73, 46.5, 100, 35.5, rad=-0.1)
arrow(73, 35.2, 100, 32)
arrow(93, 16.5, 100, 28.5, rad=0.15)
ax.text(87, 38.6, "threat.detected", fontsize=9.8, color=INK2, ha="center", va="center")
# Heartbeat: build_service(interval_seconds=5.0) in home_net_monitor/app.py
ax.text(107, 24.5, "+ heartbeat every 5 s\n+ capture.error, stopped", fontsize=9.8, color=INK2,
        ha="center", va="top")

# Consumers
# State at P3 (2026-11-16). The app is now the Qt app in qt/, not Electron.
box(116, 27, 13.5, 10, "Electron app", "starts the engine\nalert UI: in progress", fill=FILL_IO, edge=EDGE_IO, size=11.5)
box(117, 42, 12, 10, "Console view", "demo (live_view)", fill=FILL_IO, edge=EDGE_IO, size=11.5)
# "8 items" = the checks in electron/config-check/config-check.ps1 (not committed).
# The committed Qt check, qt/config_scripts/config_check.py, is the one the P3 slide
# describes with 7 settings.
box(117, 9, 12, 12, "Config check", "PowerShell,\nread-only, 8 items", fill=FILL_IO, edge=EDGE_IO,
    size=11.5)
arrow(114, 35, 117, 47)
arrow(114, 32, 117, 32)
arrow(123, 21, 123, 27)  # config check feeds the app

fig.savefig(OUT, facecolor=SURF)
