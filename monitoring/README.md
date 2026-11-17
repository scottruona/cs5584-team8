# Home Net Monitor

This is the ML-based monitoring engine for Home-Net-Scan.
It monitors network packets from PC and prevent threats.
It might be executed on background, and create output event status as a JSON file.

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
per line for an Electron main process. Use `Ctrl+C` or send a stop signal to stop it.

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
| `botnet_beacon` | Bot RF model on finished flows | `model_artifacts/bot_rf_v1.joblib` (see below) |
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

Electron should start the command-line program from its main process, not its Renderer.
The Qt app can instead embed the Python service as described above.

## Bot model

Model files are not in git. Put the CICIDS2017 MachineLearningCSV files in `datasets/`
(uses `Monday-WorkingHours` and `Friday-WorkingHours-Morning`), then:

```powershell
python -m pip install -e ".[ml]"
python -m work.train_bot        # writes model_artifacts/bot_rf_v1.joblib
```

Results and findings so far: `docs/ENGINE_STATUS.md`.

## ML baseline

The CICIDS2017 training experiment is in `src/work/`. It trains a small binary
model with the same features produced by `BasicFeatureExtractor`.

```powershell
python -m pip install -e ".[ml]"
train-home-pc-baseline
```

See `src/work/README.md` for the selected scenarios, exclusions, and limits.
