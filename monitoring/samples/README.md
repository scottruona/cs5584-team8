# Sample data

Recorded inputs and outputs from our experiments (about 7 MB). With these, the evaluation
scripts can be rerun without the VM testbed and without downloading CICIDS2017.
Commands below run from `monitoring/src`.

## Contents

| Folder | What it is | Source |
|---|---|---|
| `testbed_runs/<id>/` | All 11 live testbed runs (2026-11-09 to 11-16) | `testbed/host/run_experiment.py` |
| `suricata/<id>/` | Suricata 8.0.8 + ET Open output for the 6 runs that have a packet capture | `suricata -r capture.pcapng` (see the main README) |
| `reports/replay_friday/`, `reports/replay_monday/` | Engine alerts and scores from replaying the CICIDS2017 Friday and Monday PCAPs | `work.replay_pcap`, `work.score_replay` |
| `normal_use/<id>/` | Summaries of two normal-use runs on a real PC: 93 min of browsing, 4K video and a 5.9 GB download, and an 8.6 min adapter-loss test. IP addresses replaced | `work.normal_use_summary` |

Files in each testbed run:

| File | Contents |
|---|---|
| `metadata.json` | Date, command, git commit, Python version, VM clock offset |
| `ground_truth.jsonl` | Start and end time of each attack |
| `engine_events.jsonl` | Engine events: start, heartbeats, alerts |
| `flows.jsonl` | Per-flow header statistics and model verdicts (attack runs only) |
| `resources.jsonl` | Engine CPU and memory every 5 s |
| `nmap/*.xml`, `c2_requests.jsonl` | Attack-side logs |
| `capture.pcapng` | Packet capture, only in the 6 runs recorded with `--pcap-iface` |
| `results.md`, `results.json` | Score from `testbed/host/score_experiment.py` |

Removed before committing: `experiment.log`, `dumpcap.log`, `engine_stderr.log`,
`c2_server.log`, `suricata.log`, and the `engine_command` field of `metadata.json`.
They held absolute local file paths and are not read by any script.
The replays' `flows.csv` files (80 MB) are left out; `work.analyze_replay` then skips
only the scan-burst check.

## Privacy

The normal-use summaries keep only counts, timing, ports and the detectors' numbers;
every IP address is replaced by `internal-host` or `external-N`.
All testbed traffic is between the host's VirtualBox host-only adapter (192.168.56.1)
and our VM (192.168.56.20). The captures contain only that TCP traffic and 6 ARP
packets. They contain no personal traffic: normal-use runs never save packets.
The beacon payloads are our own simulator's HTTP check-ins.

## Rerun on the samples

| Result | Command (from `monitoring/src`) |
|---|---|
| Re-score a testbed run | `python ../testbed/host/score_experiment.py ../samples/testbed_runs/<id>` |
| Beacon CVs, size test, P2 flagged ports | `python -m work.testbed_details ../samples/testbed_runs/<id> ...` |
| Suricata per run | `python -m work.suricata_summary ../samples/testbed_runs/<id> ... --eve-root ../samples/suricata` |
| Message-size map | `python -m work.size_sweep ../samples/testbed_runs/20261111-182457_beacon/flows.jsonl` |
| Replay a recorded scan through the engine | `python -m work.replay_pcap ../samples/testbed_runs/20261111-235513_scan/capture.pcapng --out <dir>` |
| Replay analysis, false-alarm causes, CV-limit table | `python -m work.analyze_replay --reports ../samples/reports` |
| Detection rate, FNR, precision table | `python -m work.detection_table --runs ../samples/testbed_runs --reports ../samples/reports` |
| Normal-use load and alerts | read `normal_use/<id>/normal_use_summary.json` (the raw runs hold real IP addresses and are not included) |
| Diagnostic 2 figure (add `--report` for the report size) | `python work/figures/periodic_tradeoff.py ../samples periodic_tradeoff.png` |

`score_experiment.py`, `work.analyze_replay` and `work.detection_table` write their
results into the folder they read. Without the replays' `flows.csv`,
`work.detection_table` leaves out the per-burst scan row.
