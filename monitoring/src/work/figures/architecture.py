"""Architecture figure of the monitoring engine.

Usage (from monitoring/):
    python src/work/figures/architecture.py OUT.png            # slide version (13 in wide)
    python src/work/figures/architecture.py OUT.png --report   # report version, one column

The report version is drawn top to bottom at its printed size (3.5 in, one IEEE column),
so its font sizes are the sizes on paper.

Takes no input files: the numbers in the boxes are engine defaults. Where they come from:
- Port-scan rule: ScanDetector defaults in detection/scan_detector.py
  (port_threshold=20, window_seconds=30.0).
- Periodic rule: PeriodicConnectionDetector defaults in detection/periodic_detector.py
  (min_connections=6, max_cv=0.2).
- Flow table: FlowTable in capture/flow_table.py (first FIN ends a flow,
  active_timeout=120.0); 10 features = FEATURE_NAMES in features/flow_features.py.
- Bot RF: final_model.threshold = 0.1014 in reports/bot_rf_v1.json (written by
  `python -m work.train_bot`); repeat rule = BeaconDetector defaults in
  detection/bot_detector.py (min_flows=5, window_seconds=300.0).
- Event stream: JsonLineEventSink in service/events.py prints JSON lines; the Qt app passes
  its own EventSink and gets the same events as Qt signals (qt/pages/monitor.py).
- Heartbeat: build_service(interval_seconds=5.0) in home_net_monitor/app.py.
- Config check: run_checks() in qt/config_scripts/config_check.py reads 7 settings
  (network profile, firewall, Remote Desktop, LLMNR, and 3 Microsoft Defender settings).
"""

import argparse

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
parser.add_argument("out", help="output PNG file")
parser.add_argument("--report", action="store_true", help="report version: one column, top to bottom")
args = parser.parse_args()

INK, INK2, LINE, SURF = "#0b0b0b", "#52514e", "#8a8984", "#ffffff"
FILL = "#eef4fc"      # engine parts
EDGE = "#2a78d6"
FILL_IO = "#f4f3f0"   # outside the engine
EDGE_IO = "#a3a29c"
plt.rcParams.update({"font.family": ["Segoe UI", "Segoe UI Symbol"], "text.color": INK})


def make_drawers(ax, title_pt, sub_pt, label_pt, sub_gap, lw, head, unit_pt=None):
    """unit_pt: points per data unit; when given, box text is centered as one block."""

    def box(x, y, w, h, title, sub="", fill=FILL, edge=EDGE):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2",
                                    fc=fill, ec=edge, lw=lw))
        n = sub.count("\n") + 1 if sub else 0
        if unit_pt:
            title_h = title_pt * 1.2 / unit_pt
            sub_h = n * sub_pt * 1.3 / unit_pt
            gap = 0.6 if sub else 0
            top = y + h / 2 + (title_h + gap + sub_h) / 2
            ax.text(x + w / 2, top, title, ha="center", va="top", fontsize=title_pt,
                    fontweight="bold")
            if sub:
                ax.text(x + w / 2, top - title_h - gap, sub, ha="center", va="top",
                        fontsize=sub_pt, color=INK2, linespacing=1.3)
            return
        # Slide layout: title above the middle, sub-text block centered below it.
        ty = y + h / 2 + (sub_gap if sub else 0)
        ax.text(x + w / 2, ty, title, ha="center", va="center", fontsize=title_pt,
                fontweight="bold")
        if sub:
            ax.text(x + w / 2, y + h / 2 - 2.0, sub, ha="center", va="center",
                    fontsize=sub_pt, color=INK2, linespacing=1.3)

    def arrow(x1, y1, x2, y2, rad=0.0):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=head,
                                     color=LINE, lw=lw * 0.9, shrinkA=0, shrinkB=0,
                                     connectionstyle=f"arc3,rad={rad}"))

    def label(x, y, text, ha="center", va="center"):
        ax.text(x, y, text, ha=ha, va=va, fontsize=label_pt, color=INK2, linespacing=1.25)

    return box, arrow, label


def draw_report(out):
    # 100 x 132 units drawn on 3.5 x 4.62 in: 1 unit = 0.035 in in both directions.
    fig = plt.figure(figsize=(3.5, 4.62), dpi=600)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 132)
    ax.axis("off")
    fig.patch.set_facecolor(SURF)
    box, arrow, label = make_drawers(ax, title_pt=7.6, sub_pt=6.4, label_pt=6.2, sub_gap=3.0,
                                     lw=0.8, head=6, unit_pt=0.035 * 72)

    # Input
    box(28, 120, 44, 10, "Network adapter", "Wi-Fi / Ethernet", fill=FILL_IO, edge=EDGE_IO)
    arrow(50, 120, 50, 106)
    label(52, 114.5, "packets", ha="left")

    # Engine boundary
    ax.add_patch(FancyBboxPatch((2, 45), 96, 66, boxstyle="round,pad=0,rounding_size=2",
                                fc="none", ec=EDGE, lw=0.7, ls=(0, (4, 3))))
    ax.text(4, 108.3, "Python engine on the protected PC", fontsize=6.6, color=EDGE,
            va="center", fontweight="bold")

    box(28, 92, 44, 14, "Capture", "Npcap + Scapy\nheader fields only")

    # Three columns: two per-packet rules and the flow path.
    A, B, C, W = 4, 35.5, 67, 29
    top = 81
    box(A, top - 14, W, 14, "Port-scan rule", "≥ 20 ports\nin 30 s")
    box(B, top - 14, W, 14, "Periodic rule", "≥ 6 connections\ninterval CV ≤ 0.2")
    box(C, top - 17, W, 17, "Flow table", "CICFlowMeter rules\n(FIN ends, 120 s)\n10 features")
    arrow(36, 92, A + W / 2, top, rad=0.1)
    arrow(50, 92, B + W / 2, top)
    arrow(64, 92, C + W / 2, top, rad=-0.1)
    # All three arrows carry every packet; only finished flows go on to the Bot model.
    label(52, 88, "every packet", ha="left")
    label(C + W / 2 - 1.5, 61.5, "finished flows", ha="right")

    box(C, 46, W, 13, "Bot RF + repeat", "score > 0.10, ≥ 5 flows\nto one service in 5 min")
    arrow(C + W / 2, top - 17, C + W / 2, 59)

    # Event stream
    ev_x, ev_w, ev_y, ev_h = 31, 38, 26, 12
    box(ev_x, ev_y, ev_w, ev_h, "Event stream", "JSON lines (CLI)\nQt signals (app)",
        fill=FILL_IO, edge=EDGE_IO)
    arrow(A + W / 2, top - 14, 38, ev_y + ev_h, rad=0.1)
    arrow(B + W / 2, top - 14, 50, ev_y + ev_h)
    arrow(C + W / 2, 46, 62, ev_y + ev_h, rad=-0.1)
    label(5, 50, "threat.detected", ha="left")
    label(71, 32, "+ heartbeat (5 s)\n+ error, stopped", ha="left")

    # Consumers
    box(A, 3, W, 13, "Console view", "demo (live_view)", fill=FILL_IO, edge=EDGE_IO)
    box(B, 3, W, 13, "Qt app", "runs the engine,\nshows events", fill=FILL_IO, edge=EDGE_IO)
    box(C + 2, 3, W - 2, 13, "Config check", "PowerShell,\nread-only, 7 items",
        fill=FILL_IO, edge=EDGE_IO)
    arrow(42, ev_y, A + W / 2, 16, rad=0.1)
    arrow(50, ev_y, B + W / 2, 16)
    arrow(C + 2, 9.5, B + W, 9.5)

    fig.savefig(out, facecolor=SURF)


def draw_slide(out):
    fig = plt.figure(figsize=(13, 6.6), dpi=200)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 130)
    ax.set_ylim(0, 66)
    ax.axis("off")
    fig.patch.set_facecolor(SURF)
    box_, arrow_, _ = make_drawers(ax, title_pt=12.5, sub_pt=10.2, label_pt=9.8, sub_gap=1.6,
                                   lw=1.6, head=14)

    def label(x, y, text, ha="center", va="bottom"):
        ax.text(x, y, text, ha=ha, va=va, fontsize=9.8, color=INK2)

    ax.text(2, 63.5, "Monitoring engine: three detectors in parallel, one event stream",
            fontsize=18, fontweight="bold", va="top")
    ax.add_patch(FancyBboxPatch((24, 6), 72, 50, boxstyle="round,pad=0,rounding_size=2",
                                fc="none", ec=EDGE, lw=1.2, ls=(0, (4, 3))))
    ax.text(26, 54, "Python engine on the protected PC", fontsize=11, color=EDGE, va="center",
            fontweight="bold")

    box_(2, 26, 15, 12, "Network adapter", "Wi-Fi / Ethernet", fill=FILL_IO, edge=EDGE_IO)
    box_(27, 26, 17, 12, "Capture", "Npcap + Scapy\nheader fields only")
    arrow_(17, 32, 27, 32)
    label(20.5, 33.0, "packets")

    box_(52, 42, 21, 9.5, "Port-scan rule", "≥ 20 ports in 30 s")
    box_(52, 30.5, 21, 9.5, "Periodic rule", "≥ 6 connections\ninterval CV ≤ 0.2")
    box_(52, 9, 21, 15, "Flow table", "CICFlowMeter rules\n(FIN ends, 120 s timeout)\n10 features")
    box_(77, 9, 16, 15, "Bot RF + repeat", "bot_rf_v1, score > 0.10\n≥ 5 suspicious flows\nto one service in 5 min")
    arrow_(44, 35, 52, 46.5, rad=-0.15)
    arrow_(44, 32, 52, 35.2)
    arrow_(44, 29, 52, 17, rad=0.15)
    label(35.5, 40.5, "every packet")
    label(35.5, 23.0, "finished flows")
    arrow_(73, 16.5, 77, 16.5)

    box_(100, 26, 14, 12, "Event stream", "JSON lines (CLI)\nQt signals (app)", fill=FILL_IO,
         edge=EDGE_IO)
    arrow_(73, 46.5, 100, 35.5, rad=-0.1)
    arrow_(73, 35.2, 100, 32)
    arrow_(93, 16.5, 100, 28.5, rad=0.15)
    label(87, 38.6, "threat.detected", va="center")
    label(107, 24.5, "+ heartbeat every 5 s\n+ capture.error, stopped", va="top")

    box_(116, 27, 13.5, 10, "Qt app", "runs the engine,\nshows events", fill=FILL_IO, edge=EDGE_IO)
    box_(117, 42, 12, 10, "Console view", "demo (live_view)", fill=FILL_IO, edge=EDGE_IO)
    box_(117, 9, 12, 12, "Config check", "PowerShell,\nread-only, 7 items", fill=FILL_IO, edge=EDGE_IO)
    arrow_(114, 35, 117, 47)
    arrow_(114, 32, 116, 32)
    arrow_(123, 21, 123, 27)

    fig.savefig(out, facecolor=SURF)


if args.report:
    draw_report(args.out)
else:
    draw_slide(args.out)
