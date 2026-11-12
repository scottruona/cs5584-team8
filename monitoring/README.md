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

Without `--iface` nothing is captured. Each output line is a JSON event for the
Electron main process. Use `Ctrl+C` or send a stop signal to stop the process.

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
- `service/`: Manages the process and sends events to Electron.
- `model_artifacts/`: Stores trained model files for deployment.
- `tests/`: Contains pipeline unit tests.

- `testbed/`: Controlled attack experiments (VM scanner, beacon); see `testbed/README.md`.

Only the Electron main process should manage this program.
The Renderer should not start the Python process directly.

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
