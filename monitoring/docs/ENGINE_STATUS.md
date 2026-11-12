# Monitoring Engine: What We Did and What We Found

Status as of 2026-11-12. Owner: monitoring engine / ML.

## 1. Check whether the P2 model works on real traffic

**Goal:** P2 feedback asked whether our dataset results hold on real traffic.

**Finding:** the P2 scores were inflated by three dataset problems.

- **Duplicates.** A random split put near-copies of training flows in the test set (PortScan 99.9%, Bot 77%).
- **Port memorization.** The model learned "port 8080 = Bot". After changing only the port to 443, Bot detection fell to 0%.
- **Padding.** CICFlowMeter counted Ethernet padding as payload, so empty scan packets look like 6-byte packets. Real traffic has no padding, so P2 caught real 0-byte scan flows only 10.1% of the time.

With an honest time-block split, P2 DT gets Bot 60.7%, PortScan 96.2%, and a 0.82% false-positive rate.

**Next:** split the two threats and give each a detector that can work on real traffic.

## 2. New detector design

| Threat | Detector | Why |
|---|---|---|
| Port scan | Rule: ≥20 distinct ports in 30 s | Decides per packet, so it doesn't wait for flows to end |
| Botnet | New Bot RF (no port, 10 features shared by training and engine) | Removes the port shortcut |

- **Bot RF (`bot_rf_v1`):** Bot 66.6% mean (57.3% median) at a 0.47% false-positive rate.
- **Alerting:** the engine alerts only when the same destination:port gets ≥5 suspicious flows within 5 min.

**Next:** test both detectors on live traffic in the VM testbed.

## 3. Live tests

**Testbed.** The Windows host (192.168.56.1) is the protected PC, and the engine captures on its host-only adapter. A VirtualBox VM (192.168.56.20, Vagrant) on the same host-only network plays the attacker's side:

- **Port scan:** the VM runs nmap against the host, so the VM is the attacker.
- **Beacon:** the VM runs a small C2 server (`testbed/vm/c2_server.py`). A beacon script on the host (`testbed/host/beacon_sim.py`) checks in with it on a timer, so the host plays the infected PC.

No real malware is used, and all traffic stays inside 192.168.56.0/24. `testbed/host/run_experiment.py` runs each scenario, records ground truth, and `score_experiment.py` scores the engine's alerts against it.

| Test | What we did | Result |
|---|---|---|
| First beacon (HTTP check-in every 10 s) | Ran a simulated C2 beacon against the engine | **Bot score 0.000 on all flows.** Cause: our flow boundaries differed from CICFlowMeter's. We checked the source and fixed the flow table (end on the first FIN; RST does not end a flow; 120 s timeout). Scores stayed at 0. |
| ① Message size sweep | Changed the beacon's request/response sizes | The model flags flows only when the **response is about 132–146 B**: 0/36 suspicious outside that band, 12/12 inside it. It memorized the message size of CICIDS2017's single bot (ARES). |
| ② Scan: rule vs P2 model | Ran nmap SYN/connect scans (3 each, top 200 ports) and recorded the P2 verdict for every flow | Rule: **6/6, alert in 1.4–2.1 s**. P2: flagged 8.5% of flows, only ports 7205–9435 (the 8080 memorization), and its first verdict came ~120 s after the scan started. |
| ③ Jittered beacon | Added a periodic-connection rule (≥6 new connections, interval CV ≤ 0.2) and randomized the beacon interval by 0 / ±30% / ±60% | Periodic rule: **3/3** (51 / 52 / 94 s). Bot RF: **0/3**. Large jitter delays detection but doesn't reliably evade it. Simulation: detected within 18 check-ins 100% / 66% / 30% of the time at ±30 / ±60 / ±90%. |

**Conclusion:** flow-level ML trained on CICIDS2017 learns fingerprints (port → padding → message size), not behavior.

- Scans are handled by the rule.
- Beacons are handled by the periodic rule, which looks at timing *between* flows.
- ML stays in the engine as a parallel detector, and its limits are measured and reported.

The three detectors run in parallel, and any one can raise an alert. Chaining them would lose detections: in ③ the ML would have blocked all three hits.

## 4. Caveats

- ② is a preliminary run: the Windows firewall filtered every port, and only 3 runs were done per scan type.
- ③ ran one run per jitter level, on a beacon we had already used in earlier tests.
- The periodic rule's false-positive rate on normal use is **not yet measured**. This is the main open risk, because the same property that catches jittered beacons can also catch slightly regular normal apps.

## 5. Next

1. **Normal-use false-positive run (2 h, NordVPN off).** This decides whether the periodic rule stays as is. Thresholds are frozen until then.
   ```
   python testbed/host/run_experiment.py --iface Wi-Fi normal --minutes 120 --activity "web, streaming"
   ```
2. **Official measurements** for the P3 tables: scan with 10 repeats per type, and beacon.
3. **UI:** there is a new alert kind, `periodic_beacon`, alongside `port_scan` and `botnet_beacon`.
4. **Future work (after P3):**
   - Bot data from more families (e.g., CSE-CIC-IDS2018), evaluated leave-one-family-out.
   - ML on multi-flow features (interval statistics per host pair) instead of single flows.
