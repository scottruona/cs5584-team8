<a href="https://apps.microsoft.com/detail/9P8W4QHX04FQ?referrer=appbadge&mode=full" target="_blank"  rel="noopener noreferrer">
	<img src="https://get.microsoft.com/images/en-us%20dark.svg" width="200"/>
</a>

# Simple Network Protection for Home PCs (CS/ECE 5584, Team 8)
Team: Scott Ruona, Rafe Sholler, Jaemyung Yu | Track: Industry

A Windows app that watches a home PC's network traffic and warns the user about port
scans and bot-like "check-in" traffic. It has two parts:

- **Desktop app** (`qt/`, Python + Qt): runs the engine, shows its events, and checks a
  few Windows security settings.
- **Monitoring engine** (`monitoring/`, Python): reads packet headers (never contents),
  runs three detectors (a port-scan rule, a periodic-connection rule and a Bot ML model),
  and reports alerts as events.

## Repository layout

| Path | What it holds |
|---|---|
| `qt/` | Desktop app |
| `monitoring/src/home_net_monitor/` | The engine (capture, detectors, event output) |
| `monitoring/src/work/` | Training, evaluation and figure scripts used for the report |
| `monitoring/testbed/` | VM testbed: nmap scans and a harmless bot stand-in |
| `monitoring/samples/` | Recorded experiment data, so results can be rerun without the testbed or the dataset |
| `monitoring/model_artifacts/` | The trained Bot model and the old P2 model (for comparison) |
| `monitoring/tests/` | Unit tests |

## 1. Desktop app (Qt)

Code for the Qt user interface is in the `qt` directory.

### 1.1 Requirements

- Windows 11
- uv ([Installation Options](https://docs.astral.sh/uv/getting-started/installation/))
- [Npcap](https://npcap.com) *(required for running application, not for development)*.
  The application will prompt you to install Npcap if it is not found.

### 1.2 Set up

```powershell
git clone <this repository>
cd cs5584-team8\qt
uv sync
```

### 1.3 Run the application

While still in the `cs5584-team8\qt` directory, run:

```powershell
  uv run HomeNetMonitor.py
```

The application window will open to the "Monitor" page.
You can access the "Configuration" page using the button on the left.

### 1.4 Build the executable


While still in the `cs5584-team8\qt` directory, run:

```powershell
uv run pyside6-deploy -c .\pysidedeploy.spec
```

The application files will be available at `cs5584-team8\build\HomeNetMonitor.dist\`, 
and can be started by running `HomeNetMonitor.exe`.

## 2. Monitoring engine

Everything below is in `monitoring/`: the engine, the experiments behind the report,
and how to rerun them.

### 2.1 Requirements

- Windows 11 (preferred)
- Python 3.11 or newer (we used 3.14.3)
- [Npcap](https://npcap.com) only for live monitoring. Setup, tests and the result
  scripts below do not need it.

### 2.2 Set up

```powershell
git clone <this repository>
cd cs5584-team8\monitoring
powershell -ExecutionPolicy Bypass -File setup.ps1
```

This creates `.venv`, installs the exact package versions in `requirements-lock.txt`,
and runs the tests. Expected: `67 passed, 1 skipped` (the skipped test needs the
CICIDS2017 dataset).

### 2.3 Reproduce the results on the report (no downloads)

All commands run from `monitoring\src` with the environment active. From `monitoring`,
where setup ended:

```powershell
.venv\Scripts\Activate.ps1
cd src
```

Each step: the report result, the command, and what it should print.

1. **Detection rate, miss rate and precision per detector**
   ```powershell
   python -m work.detection_table --runs ..\samples\testbed_runs --reports ..\samples\reports
   ```
   Live: scans 6/6, beacons 6/6 (timing rule) and 0/8 (Bot model). Replay: infected
   hosts 5/5, precision 3.2% (Bot model) and 8.6% (timing rule). The FNR (miss rate)
   column is 0% on these rows except the Bot model's 0/8 (100%).
   This table counts the Friday port scan per attacker (1/1). The report also counts it
   per scan burst (4 of 5 caught, miss rate 20%); that needs the full replay's flow list,
   which holds real IP addresses and is not in `samples`. See 2.5.1 to reproduce it.

2. **False alarms on a benign day, their causes, and stricter timing limits**
   ```powershell
   python -m work.analyze_replay --reports ..\samples\reports
   ```
   745 false alarms (7.67 per host-hour), about half of them web traffic;
   200 / 367 / 548 / 745 false alarms at limits 0.001 / 0.01 / 0.05 / 0.2.

3. **Live scan test, with the old P2 model on the same scans**
   ```powershell
   python ..\testbed\host\score_experiment.py ..\samples\testbed_runs\20261111-235513_scan
   ```
   6/6 detected; the P2 model flags only 34 of 400 flows per scan.

4. **Timing spread of the jittered beacons (0%, ±30%, ±60%)**
   ```powershell
   python -m work.testbed_details ..\samples\testbed_runs\20261112-004350_beacon ..\samples\testbed_runs\20261112-004733_beacon ..\samples\testbed_runs\20261112-005121_beacon
   ```
   Interval CV 0.0004 / 0.1246 / 0.1932, all caught by the timing rule; the Bot model
   flags 0 of 18 check-ins in each.

5. **Suricata on the same packets**
   ```powershell
   $runs = Get-ChildItem -Directory ..\samples\suricata | ForEach-Object { "..\samples\testbed_runs\" + $_.Name }
   python -m work.suricata_summary $runs --eve-root ..\samples\suricata
   ```
   Scans 6/6 (first alert 1.1–2.8 s, database-port rules); beacons detected only by
   Python-specific signatures.

6. **The Bot model reacts to message size**
   ```powershell
   python -m work.size_sweep ..\samples\testbed_runs\20261111-182457_beacon\flows.jsonl
   ```
   Suspicious for most requests only with 132–146-byte replies; 99.5% of the suspicious
   cases lie within 15 bytes of that range.

7. **How often random delay escapes the timing rule**
   ```powershell
   python -m work.jitter_sim
   ```
   Caught within 18 check-ins: 100% / 65.4% / 30.6% for ±30 / 60 / 90% delay.

8. **Making figures (used in the report)**
   ```powershell
   python work\figures\periodic_tradeoff.py ..\samples tradeoff.png --report
   python work\figures\architecture.py architecture.png --report
   python work\figures\rule_timelines.py ..\samples\testbed_runs rule_timelines.png
   ```

9. **Load and adapter loss on a real PC (recorded summaries included):** open
   `..\samples\normal_use\<id>\normal_use_summary.json`. 93 minutes, CPU 1.1% on
   average, under 300 MB; adapter outages of 50 s and 75 s with the status still "ok".
   These are the summaries of our two test runs. To measure normal traffic on your own
   PC and summarize it the same way, see 2.5.4.

Each script writes its results next to its input. The raw normal-use runs hold real IP
addresses, so only their anonymized summaries are included.

### 2.4 Run the monitor

**Demo (no Npcap or VM needed):** replay a recorded scan through the console view.

```powershell
python -m work.live_view --from-record ..\samples\testbed_runs\20261111-235513_scan --speed 20
```

It shows `PROTECTED`, then six port-scan alert boxes, then `NOT PROTECTED` when the
recording ends.

**Live monitoring (needs Npcap):**

```powershell
python -m home_net_monitor --list-ifaces        # find your adapter name
python -m work.live_view --iface "Wi-Fi"        # readable console view; Ctrl+C to stop
python -m home_net_monitor --iface "Wi-Fi"      # raw JSON events, one per line
```

### 2.5 Full reproduction (optional)

Section 2.3 reads recorded data from `monitoring\samples\`. This section makes that data
again from scratch. To rerun 2.3 on the new data, replace `..\samples\reports`
with `..\reports` and `..\samples\testbed_runs` with `..\testbed\runs`. Commands run from
`monitoring\src` unless noted.

#### 2.5.1 Model training, P2 audit and dataset replays

**What it does:** trains the Bot model on CICIDS2017, checks why the earlier P2 model's
near-perfect score did not hold up, then feeds two recorded days (Friday: attacks,
Monday: benign) through the engine as if they were live.

**Install:** download from <https://www.unb.ca/cic/datasets/ids-2017.html> (free
registration):

- `MachineLearningCSV.zip`: CSVs for training and the P2 audit
- `GeneratedLabelledFlows.zip`: labeled CSVs for scoring the replays
- `PCAPs\Friday-WorkingHours.pcap` (8.8 GB) and `PCAPs\Monday-WorkingHours.pcap` (10.8 GB)

Only the Monday and Friday files are used. The two ZIPs contain CSVs **with the same file
names**, so put them in different folders as below. Folder names must match exactly.

```text
monitoring\datasets\
├── Monday-WorkingHours.pcap_ISCX.csv                     <- from MachineLearningCSV (training, audit)
├── Friday-WorkingHours-Morning.pcap_ISCX.csv
├── Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
├── TrafficLabelling_\                                    <- from GeneratedLabelledFlows (replay labels)
│   ├── Monday-WorkingHours.pcap_ISCX.csv
│   ├── Friday-WorkingHours-Morning.pcap_ISCX.csv
│   ├── Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
│   └── Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
└── pcap\                                                 <- from PCAPs (replays)
    ├── Monday-WorkingHours.pcap
    └── Friday-WorkingHours.pcap
```

If a file is missing, the scripts stop with a message naming it.

**Run:**

```powershell
python -m work.train_bot --name bot_rf_check      # a new name, so the committed model is not overwritten
python -m work.compare_bot_models
python -m work.audit_p2
python -m work.replay_pcap ..\datasets\pcap\Friday-WorkingHours.pcap --out ..\reports\replay_friday
python -m work.score_replay ..\reports\replay_friday (Get-ChildItem ..\datasets\TrafficLabelling_\Friday-*.csv).FullName
python -m work.replay_pcap ..\datasets\pcap\Monday-WorkingHours.pcap --out ..\reports\replay_monday
python -m work.score_replay ..\reports\replay_monday ..\datasets\TrafficLabelling_\Monday-WorkingHours.pcap_ISCX.csv
python -m work.cv_limits ..\datasets\pcap\Monday-WorkingHours.pcap ..\datasets\pcap\Friday-WorkingHours.pcap --out ..\reports\cv_limits.csv
```

**Check:**

- `reports\bot_rf_check.json`: about 66% Bot detection at 0.47% false positives.
- `compare_bot_models` prints, and saves to `reports\bot_model_comparison.json`, a single
  decision tree against the forest under the same evaluation: Bot 65.2% vs 66.4% on
  average, but false positives 0.01–0.54% vs 0.44–0.50% across blocks (target 0.5%), and
  30.3% vs 66.3% with the worst-case padding removed.
- `audit_p2` prints, and saves to `reports\audit_p2.json`: test rows with an identical
  training row 70.5% (benign) / 73.0% (Bot) / 99.9% (PortScan); with a time-block split
  instead of a random one, the P2 model detects Bot 64.4% and PortScan 99.8% at 0.91%
  false positives.
- With `reports\replay_*\` in place, rerun 2.3 steps 1 and 2 with
  `--reports ..\reports`, and step 8 with `..` in place of `..\samples`. Step 2 then also
  lists the attacker's scan bursts in the Friday replay (it needs `replay_friday\flows.csv`):
  the scan rule alerted on 4 of 5 (miss rate 20%), the first after 43.5 s; the missed
  burst covered 82 ports.
- `reports\cv_limits.csv`: the periodic rule rerun on both captures at each CV limit.
  Monday false alarms 200 / 367 / 548 / 745 for limits 0.001 / 0.01 / 0.05 / 0.2, and the
  5 infected Friday hosts caught at every limit (the same values as
  `samples\reports\cv_limits.csv`).

#### 2.5.2 VM testbed (live attacks)

**What it does:** on a VirtualBox host-only network, an Ubuntu VM (`192.168.56.20`) scans
this PC (`192.168.56.1`) with nmap, and a harmless Python "bot" checks in with a stand-in
server on the VM. One command starts the engine, runs the attack, and scores the result.

| Program | Runs on | What it does |
|---|---|---|
| `testbed\Vagrantfile` | host | Creates the attacker VM: Ubuntu 24.04 with nmap, at `192.168.56.20` |
| `testbed\vm\run_scans.py` | VM | nmap SYN and connect scans of the 200 most common ports on this PC; logs each scan's start and end |
| `testbed\vm\c2_server.py` | VM | Stand-in for a bot's command server: answers check-ins with filler text and logs them; never runs anything it receives |
| `testbed\host\beacon_sim.py` | host | Stand-in for a bot: sends HTTP check-ins to the VM on a timer, with optional random delay and message sizes; carries no commands or data |
| `testbed\host\run_experiment.py` | host | Runs one experiment: starts the engine (and dumpcap), starts the attack, stops everything, scores |
| `testbed\host\score_experiment.py` | host | Matches the engine's alerts to the logged attack times and writes `results.md` |

**Where the VM lives:** run `vagrant up` inside `monitoring\testbed`, next to the
`Vagrantfile`. Vagrant shares that folder with the VM as `/vagrant`, so the VM sees
`vm\run_scans.py` and `vm\c2_server.py` as `/vagrant/vm/...` and runs them without copying
anything, and their logs land in `testbed\runs\` on this PC. `run_experiment.py` starts
them through `vagrant ssh` from the same folder, so nothing needs to be installed in the
VM by hand.

**Install:** [VirtualBox](https://www.virtualbox.org), [Vagrant](https://www.vagrantup.com),
[Npcap](https://npcap.com) and [Wireshark](https://www.wireshark.org) (for `dumpcap`). Then:

```powershell
cd ..\testbed; vagrant up; cd ..\src                 # creates the VM; 5-10 min the first time
python -m home_net_monitor --list-ifaces             # find the adapter with 192.168.56.1
& "C:\Program Files\Wireshark\dumpcap.exe" -D        # find the number of the same adapter
```

**Values that differ per PC:**

| In the commands | What to put | How to find it |
|---|---|---|
| `"Ethernet 2"` | Name of the VirtualBox host-only adapter | The `--list-ifaces` entry with `192.168.56.1`. Windows names it `Ethernet N`, not "VirtualBox". |
| `5` | dumpcap's number for the same adapter | The `dumpcap -D` line ending with that adapter name. Only needed to save packets for Suricata; drop `--pcap-iface 5` otherwise. |
| Wireshark path | Your `dumpcap.exe` location | Only if Wireshark is not in `C:\Program Files\Wireshark`; then add its folder to `PATH`. |

The addresses `192.168.56.1` and `.20` are the same on every PC: `vagrant up` sets up
this network, and the tools refuse any other target.

**Run** from `monitoring`:

```powershell
cd ..
python testbed\host\run_experiment.py --iface "Ethernet 2" scan --repeat 3 --pcap-iface 5
python testbed\host\run_experiment.py --iface "Ethernet 2" beacon --ports 443 --repeat 1 --jitter 0.3 --pcap-iface 5
```

The scan run takes about 8 minutes, the beacon run about 3.5 minutes.

**Check:** a results table is printed at the end and saved as
`testbed\runs\<date-time>_<scan|beacon>\results.md`: every scan and beacon should be
detected. The same folder holds the alerts, flows and packets that 2.3 steps 3, 4, 6
and Suricata read; use `..\testbed\runs\<folder>` in place of `..\samples\testbed_runs\<folder>`.

**If something goes wrong:**

- `vagrant up` stops at `SSH auth method: private key`: run `vagrant halt --force`, then
  `vagrant up` again.
- nmap reports every port as filtered: normal, Windows Firewall drops the probes. The
  engine still sees them; do not change the firewall.
- The run ends as invalid with no flows: `--iface` is not the host-only adapter.

More options: [monitoring/testbed/README.md](monitoring/testbed/README.md).

#### 2.5.3 Suricata comparison

**What it does:** runs a standard signature IDS on the same packets to compare with our
detectors. The packets are in `samples`, so no VM is needed.

**Install:** Suricata 8.0.8 for Windows (`Suricata-8.0.8-1-64bit.msi`, needs admin) from
<https://suricata.io/download/>. Put `emerging-all.rules` and `classification.config`
from <https://rules.emergingthreats.net/open/suricata-7.0.3/> into `C:\suri\`, then drop
the 9 rules the Windows build cannot load:

```powershell
Get-Content C:\suri\emerging-all.rules | Where-Object { $_ -notmatch 'file\.magic' } | Set-Content C:\suri\emerging-all.win.rules
```

**Values that differ per PC:**

| In the commands | What to put |
|---|---|
| `$S`, `$C` | Paths of `suricata.exe` and `suricata.yaml`, if Suricata is not in `C:\Program Files\Suricata` |
| `C:\suri\` | Any folder you like; change every occurrence |
| `samples\testbed_runs` | `testbed\runs` to use your own runs from 2.5.2 |

Keep `HOME_NET=[192.168.56.1/32]` as is: it is the testbed address of the protected PC.

**Run** from `monitoring` (`cd ..` if you are in `src`):

```powershell
$S = "C:\Program Files\Suricata\suricata.exe"; $C = "C:\Program Files\Suricata\suricata.yaml"
foreach ($run in Get-ChildItem samples\testbed_runs -Directory) {
  $pcap = Join-Path $run.FullName "capture.pcapng"
  if (-not (Test-Path $pcap)) { continue }
  $out = "C:\suri\out\$($run.Name)"
  Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force $out | Out-Null
  & $S -c $C -S C:\suri\emerging-all.win.rules --set "classification-file=C:\suri\classification.config" `
    -k none --set "vars.address-groups.HOME_NET=[192.168.56.1/32]" -r $pcap -l $out
}
```

**Check:** run 2.3 step 5 with `--eve-root C:\suri\out`. Detection counts and rules
match; a scan's first-alert time can differ by about a second between runs.

#### 2.5.4 Normal use on your own PC

**What it does:** runs the engine while you use the PC as usual, then computes its load,
capture health and false alarms. Only alerts and CPU/memory samples are saved, never
packets or flows. No VM is needed.

**Values that differ per PC:** `--iface` is your Internet adapter
(`python -m home_net_monitor --list-ifaces`), for example `Wi-Fi`.

**Record** from `monitoring` (`cd ..` if you are in `src`). Ctrl+C ends the run early and
still saves it.

```powershell
python testbed\host\run_experiment.py --iface "Wi-Fi" normal --minutes 120 --activity "web, video"
```

The run is saved in `testbed\runs\<date-time>_normal\`. For the adapter-loss test, run it
for about 10 minutes and, while it runs, turn Wi-Fi off and on, then disable and re-enable
the adapter.

**Summarize** from `src`:

```powershell
python -m work.normal_use_summary ..\testbed\runs\<date-time>_normal
```

It prints the summary and saves `normal_use_summary.json` and `alerts_anonymized.jsonl`
(addresses replaced) in the run folder.

**Check:** the summary gives the duration, packets per second, CPU (mean / 95th
percentile / max), memory, packets dropped by the engine queue, alerts per detector, and
`zero_packet_gaps` (periods with no packets while the status stayed "ok"). The numbers
depend on your PC and traffic, so they will differ from ours. Our two raw runs hold real
IP addresses and are not included; this command on them gives the same numbers as the
summaries in `samples\normal_use` (we only rewrote their `activity` description).

### 2.6 Configuration

There are no secrets, keys or config files. Detector settings are constructor defaults,
each explained where it is defined (`monitoring/src/home_net_monitor/detection/`):

| Detector | Default | File |
|---|---|---|
| Port scan | 20 different ports on one host within 30 s | `scan_detector.py` |
| Periodic connections | 6 connections, mean gap 5 s to 1 h, gap CV ≤ 0.2 | `periodic_detector.py` |
| Bot model | 5 suspicious flows to one service within 5 min | `bot_detector.py` |

Engine options: `--no-bot`, `--no-periodic`, `--record-dir DIR` (save events),
`--record-flows` (also save flow headers; for tests only). See
`python -m home_net_monitor --help`.

### 2.7 Known limitations

- The periodic rule also flags ordinary software that polls on a timer (745 false
  alarms on a benign CICIDS2017 day; on a real PC, 13 alerts from 2 services in 93 minutes).
- The Bot model learned CICIDS2017's message sizes rather than bot behavior; it missed
  all 8 default-size live beacons.
- One port scan touches hundreds of ports, and the Bot and periodic detectors then
  alert once per port.
- When the network adapter drops, the engine keeps running and resumes on its own, but
  it does not flag the gap: the status stays "ok" while no packets arrive.
- IPv4 only. At peak load (7,400 packets/s) capture used one full CPU core; losses
  inside Npcap were not measured.

## 3. Data, privacy and ethics

- The engine keeps header fields only and sends nothing over the network.
- All attacks were run only inside our own isolated VirtualBox host-only network
  (192.168.56.0/24), from our VM against our own PC. The testbed tools refuse any other
  target. No real malware was used: the "bot" is a short Python script that sends HTTP
  check-ins to a stand-in server on the VM.
- Normal-use runs on a real PC save no packets or flows; the published summaries
  replace every IP address.
- CICIDS2017 is a public dataset from the Canadian Institute for Cybersecurity.
