# Home Net Monitor

Setup, result reproduction and the Qt app are in the top-level `README.md`. This page
describes the engine for developers.

This is the monitoring engine for Home-Net-Scan. It watches the PC's network packets in
the background, raises alerts on port scans and bot-like traffic (it does not block
anything), and writes its status and alerts as JSON events.

## Environment

Python 3.11>  needed.

```powershell

cd monitoring
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

Live capture on Windows needs Npcap.

## Execution

```powershell
home-net-monitor --list-ifaces          # show capture interface names
home-net-monitor --iface "Wi-Fi"        # monitor that interface (runs until stopped)
home-net-monitor --once                 # one cycle, then exit (no capture without --iface)
```

Without `--iface` nothing is captured. The command-line program writes one JSON event
per line. Use `Ctrl+C` or send a stop signal to stop it.

## Embedding in the Qt application

The Python Qt app can use the engine directly instead of starting the command-line
program. Build it with `home_net_monitor.app.build_service`, provide an `EventSink`
that forwards events through Qt signals, and call
`service.run(install_signal_handlers=False)` from a `QThread`. Stop it with
`service.stop()`. Do not update Qt widgets directly from the event sink; handle the
signals on the GUI thread.

Detectors (all run in parallel; any one can raise an alert):

| Alert kind | Detector | Needs |
|---|---|---|
| `port_scan` | Rule: 20+ ports of one host within 30 s | — |
| `botnet_beacon` | Bot RF model on finished flows | `model_artifacts/bot_rf_v1.joblib` (included) |
| `periodic_beacon` | Rule: regular repeated connections to one service | — |

If the Bot model file is missing, the engine turns Bot detection off and keeps the rules running.

Useful options (`home-net-monitor --help` for all):

- `--no-bot`, `--no-periodic`: turn a detector off.
- `--record-dir DIR`: save engine events for later analysis. Add `--record-flows` to also
  save every flow's headers and verdict (testing only, not during personal use).
- `--compare-model FILE`: also record the P2 model's verdict per flow (needs `--record-flows`).

Run without installing:

```powershell
$env:PYTHONPATH = "src"
python -m home_net_monitor --iface "Wi-Fi"
```

## Structure

- `capture/`: Collects packets or network flows.
- `features/`: Converts network data into ML features.
- `detection/`: Loads the model and detects threats.
- `service/`: Manages packet processing and emits monitoring events.
- `model_artifacts/`: Stores trained model files for deployment.
- `tests/`: Contains pipeline unit tests.

- `testbed/`: Controlled attack experiments (VM scanner, beacon); see `testbed/README.md`.

## Bot model

The trained model is included. To retrain, put the CICIDS2017 MachineLearningCSV files in
`datasets/` (uses `Monday-WorkingHours` and `Friday-WorkingHours-Morning`), then:

```powershell
python -m pip install -e ".[ml]"
python -m work.train_bot --name bot_rf_check   # the default name overwrites the included model
```

## P2 model (comparison only)

`model_artifacts/cicids2017_home_pc_decision_tree.joblib` is the earlier P2 model: a
Decision Tree on 4 features (packets, bytes, bytes per packet, destination port) trained on
CICIDS2017 Bot and PortScan vs. benign rows. The engine never alerts on it; it is only
scored next to our detectors. `python -m work.audit_p2` shows why its high test score did
not hold up. To retrain it:

```powershell
python -m work.baseline --model-out ..\reports\p2_check.joblib   # the default path overwrites the included model
```
