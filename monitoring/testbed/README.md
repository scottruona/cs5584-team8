# Testbed

Tools for testing the monitoring engine against controlled attacks. The Windows PC is the
protected machine (`192.168.56.1`), and a VirtualBox VM is the attacker (`192.168.56.20`),
connected by a host-only network. One command runs the engine, generates the attack, and
scores whether the engine raised the right alert.

Only harmless traffic is generated: nmap scans and periodic HTTP check-ins. The VM and
host tools refuse targets outside `192.168.56.0/24`.

## Layout

```text
testbed/              shared with the VM as /vagrant
├── Vagrantfile       attacker VM (Ubuntu 24.04, nmap, python3)
├── vm/               runs inside the VM
│   ├── run_scans.py      nmap SYN/connect scans, logs start/end times
│   └── c2_server.py      harmless HTTP server that logs bot check-ins
├── host/             runs on Windows
│   ├── run_experiment.py run a whole experiment
│   ├── beacon_sim.py     bot-like periodic check-ins to the VM
│   └── score_experiment.py match alerts to attacks and write results
└── runs/             one folder per experiment (not committed)
```

## Setup

Requirements: VirtualBox, Vagrant, Npcap, and optionally Wireshark (for `dumpcap`).

```powershell
cd monitoring\testbed
vagrant up            # first run takes 5-10 minutes
cd ..
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[testbed]"
python -m home_net_monitor --list-ifaces   # find the host-only adapter name
```

The host-only adapter is the interface with address `192.168.56.1`. Windows shows it by
its connection name (for example `Ethernet 2`), not as "VirtualBox Host-Only".

If `vagrant up` hangs at `SSH auth method: private key`, run `vagrant halt --force` and
then `vagrant up` again.

## Run an experiment

Run from the `monitoring` folder. Replace `"Ethernet 2"` with your host-only adapter name.

```powershell
# Port scans: 10 SYN + 10 connect scans, 70 s apart (about 40 minutes)
python testbed\host\run_experiment.py --iface "Ethernet 2" scan

# Bot beacons: check-ins to ports 8080 and 443, 5 runs each (about 80 minutes)
python testbed\host\run_experiment.py --iface "Ethernet 2" beacon

# Normal use: false alerts and CPU/memory over 2 hours of ordinary use
python testbed\host\run_experiment.py --iface Wi-Fi normal --minutes 120 --activity "web, video"
```

| Option | Meaning |
|---|---|
| `--iface` | Interface the engine captures on. Without it the engine captures nothing. |
| `--note` | Free text saved with the experiment, e.g. the detector settings |
| `--pcap-iface N` | Also save a packet capture with dumpcap (`dumpcap -D` lists the numbers) |
| `scan --repeat 1 --pause 5 --top-ports 30` | Quick smoke test |

A pause shorter than 60 s makes the second scan fall inside the detector's 60 s alert
cooldown, so it is scored as missed. This is expected.

Normal-use runs save only alerts and resource usage, never packets or flows.

## Results

Each run creates `testbed/runs/<date-time>_<scenario>/`. The results table is printed at
the end and saved as `results.md` and `results.json`.

- **Detected:** an alert of the expected kind from the attacking IP between the attack start
  and 10 s (scan) or 120 s (beacon) after its end.
- **Invalid:** the run cannot be judged (attack failed, engine not running, or no flows
  processed). Invalid runs are not counted as missed.
- **Alerts matching no run:** candidate false positives.

| File | Contents |
|---|---|
| `metadata.json` | Date, git commit, commands, Python version, note, VM clock offset |
| `ground_truth.jsonl` | Start and end time of each attack |
| `engine_events.jsonl` | Engine events: start, heartbeats, alerts |
| `flows.jsonl` | Per-flow headers, features and verdict (attack runs only) |
| `resources.jsonl` | Engine CPU and memory every 5 s |
| `nmap/*.xml`, `c2_requests.jsonl` | Raw attack-side logs |
| `capture.pcapng` | Packets, if `--pcap-iface` was given |

To re-score a folder: `python testbed\host\score_experiment.py testbed\runs\<folder>`

## Manual run

Start the engine yourself, then attack from the VM. Use the same folder for both.

```powershell
python -m home_net_monitor --iface "Ethernet 2" --record-dir testbed\runs\manual01 --record-flows
```

```bash
# in the VM: cd monitoring\testbed; vagrant ssh
sudo python3 /vagrant/vm/run_scans.py --experiment-dir /vagrant/runs/manual01 --repeat 2
```

Stop the engine with Ctrl+C, then run `score_experiment.py` on the folder. Manual runs do
not measure the VM clock offset, so the results include a warning.

## Alert format expected by the scorer

`threat.detected` events must include `payload.kind` (`port_scan` or `botnet_beacon`) and
`payload.source_ip`. Heartbeats must include `flows_processed`.
