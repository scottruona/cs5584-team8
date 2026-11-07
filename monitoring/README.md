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

## Execution

One-time execution

```powershell
home-net-monitor --once
```

execute as a background process

```powershell
home-net-monitor --interval 5
```

execute without setup

```powershell
$env:PYTHONPATH = "src"
python -m home_net_monitor --once
```

Each output line is a JSON event for the Electron main process.
Use `Ctrl+C` or send a stop signal to stop the process.

## Structure

- `capture/`: Collects packets or network flows.
- `features/`: Converts network data into ML features.
- `detection/`: Loads the model and detects threats.
- `service/`: Manages the process and sends events to Electron.
- `model_artifacts/`: Stores trained model files for deployment.
- `tests/`: Contains pipeline unit tests.

Create a `PacketSource` implementation for real traffic capture and pass it to
`MonitoringService`. Only the Electron main process should manage this program.
The Renderer should not start the Python process directly.

## ML baseline

The CICIDS2017 training experiment is in `src/work/`. It trains a small binary
model with the same features produced by `BasicFeatureExtractor`.

```powershell
python -m pip install -e ".[ml]"
train-home-pc-baseline
```

See `src/work/README.md` for the selected scenarios, exclusions, and limits.
