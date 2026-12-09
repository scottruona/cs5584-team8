# Monitoring Engine: What We Did and What We Found

Status as of 2026-11-16. Owner: monitoring engine / ML.

**Summary**

- A rule catches port scans: 6/6 live, and all 4 wide scans in a full day of real traffic.
- A timing rule catches beacons: 3/3 jittered live beacons, and all 5 infected hosts in real traffic.
  - It also flags regular benign services, about 7.7 alerts per host-hour on a benign-only day.
- Flow-level ML trained on CICIDS2017 learned fingerprints (port, padding, message size) rather than bot behavior.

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

## 4. Replay of a full day of real traffic (CICIDS2017 PCAP)

**Goal:** the testbed only had our own simulated beacon. To check the detectors on a real bot and on a full day of benign traffic, we replayed the original CICIDS2017 PCAPs through the engine without filtering.

- Friday (bot and attacks): 10.0M packets, 8.0 h.
- Monday (benign only): 11.7M packets, 8.1 h.

**Method**

- `src/work/replay_pcap.py` feeds the PCAP to the engine offline, using packet timestamps. It uses the same detectors and default thresholds as live capture.
  - Its fast parser matches the engine's Scapy conversion: 0 mismatches on Friday's first 200k packets. See `tests/test_replay_pcap.py`.
  - A full day takes about 150 s (about 70k packets/s).
- `src/work/score_replay.py` scores alerts against the TrafficLabelling CSV labels by IP pair. The bot is ARES (C2 205.174.165.73, 5 infected hosts), per the dataset page.

```
python -m work.replay_pcap datasets/pcap/Friday-WorkingHours.pcap --out reports/replay_friday
```

| Detector | Attack detection (Friday) | Benign false alarms (Friday) | Benign false alarms (Monday) | Fair test? |
|---|---|---|---|---|
| Scan rule | All 4 wide scans | 1 | **0** | Yes |
| Bot RF + repeat rule | **5/5** infected hosts, 30–41 s | 1 | **0** | **No**: trained on these ARES flows and on Monday's benign flows |
| Periodic rule | **5/5** infected hosts, 51–429 s | **555** (69 services) | **745** (12 hosts, 144 services) | Yes |

**What this shows**

- **Scan rule:** near-perfect on real traffic. One window that the dataset labels PortScan (13:55–14:16 local) only touched 5 ports repeatedly. That is not a port scan by our definition, so it is not counted as a miss.
- **Bot RF:** its flow-level suspect rate is 74.3% of the engine-built Bot flows, and the benign rate is 0.54–0.61% (0.47% at training). This confirms the features match between the CSV and the engine on real bot traffic. It is not a detection-rate claim, because the model was trained on this bot. It only fired while ARES was exchanging commands (10:04–10:59). It missed the ~101 s heartbeat that continued all day.
- **Periodic rule:** caught all 5 real bots in a fair test, but raised **about 7.7 false alarms per host-hour** on Monday.
  - The sources were SMB (445/139), domain-controller LDAP (389/3268), FTP (21), and external HTTPS/HTTP polling.
  - Even counting only external destinations leaves 380 alerts on Monday.
  - A stricter CV limit trades false alarms for evasion (analysis only; the threshold was not changed):

    | CV limit | Monday false alarms | ARES hosts caught (Fri) | Our jittered beacon (CV 0.12 / 0.19) |
    |---|---|---|---|
    | ≤ 0.001 | 169 (1.7 per host-hour) | 5/5 | missed / missed |
    | ≤ 0.01 | 334 (3.4) | 5/5 | missed / missed |
    | ≤ 0.05 | 507 (5.2) | 5/5 | missed / missed |
    | ≤ 0.2 (current) | 745 (7.7) | 5/5 | caught / caught |

    ARES checks in on a fixed timer (median alert CV 0.0001), so it is caught at every limit. Even at ≤ 0.001, 40 benign services still alert. The jittered-beacon column uses the CV at which each testbed alert fired (§3 ③).
  - **Timing regularity alone cannot separate benign polling from a bot without becoming easy to evade by adding jitter.**
  - CICIDS2017's benign traffic comes from scripted agents and may be more regular than a real user. OS services such as SMB and LDAP behave the same either way.
- **Attack traffic, wrong alert type:** during the scan and DoS windows, the attacker pair also raised 1,092 `botnet_beacon` and 1,990 `periodic_beacon` alerts. They are on real attacks, but the kind is wrong and the volume is a flood.

**Decision for P3:** no thresholds were changed after seeing Friday. Tuning, if any, must use Monday and be re-tested on Friday. The periodic rule's alerts should be shown as "needs review", not as confirmed threats. The engine does not yet carry a severity field, so the UI has to map it from `kind`.

## 5. Comparison with an existing detector (Suricata)

**Setup**

- Suricata 8.0.8 (Windows) with ET Open rules (2026-11-13), run offline (`-r`) on the packets recorded during the live tests.
  - 51,708 of 51,717 rules loaded. The 9 excluded rules use `file.magic`, which the Windows build does not support (archive-file rules unrelated to scans or C2).
  - Settings: checksum validation off (`-k none`). `HOME_NET` is the protected host only (192.168.56.1/32), so the VM counts as external.
- Same packets and the same ground truth as our engine. We compare detection only, not latency or resource use.
- Note: the Windows build writes local time (UTC−5) in `eve.json` but labels it `-0600`. Alerts were matched to runs after correcting this.

| Recorded runs | Suricata + ET Open | Our engine |
|---|---|---|
| nmap scans (3 SYN + 3 connect, top 200 ports) | **6/6**, first alert 2.1–3.8 s (packet time) | **6/6**, 1.4–2.1 s (live, including processing) |
| Beacons, 18 check-ins every 10 s, jitter 0 / ±30% / ±60% (3 runs) | **3/3, all from ET INFO rules** | **3/3** periodic (alert after 50.5 / 52.0 / 93.5 s; CV 0.0003 / 0.12 / 0.19), Bot RF 0/3 |
| Earlier short beacons (9 runs: 5 check-ins, or 6 at 2 s intervals) | 9/9, **all from ET INFO rules** | 0/9 periodic (outside the rule's range: it needs ≥6 check-ins ≥5 s apart), Bot RF 1/8 |

- **Scans:** Suricata's alerts all came from "suspicious inbound to a database port" (1433, 1521, 3306, 5432) and SSH-scan rules. A scan that avoids those ports may not trigger them (not tested). Our rule does not depend on which ports are probed.
- **Beacons:** every Suricata alert came from one of three rules:
  - the Python-urllib User-Agent
  - the Python BaseHTTP server banner
  - plain HTTP on port 443 (earlier short runs only)

  These are artifacts of our Python simulator, not beacon behavior. A real bot using TLS or a normal User-Agent would not trigger them (expected, not tested). This mirrors the dataset problem: a detector can key on incidental features of its test traffic.
- **The fair beacon comparison** is the 3-run row: the same recorded packets, inside the periodic rule's range. The runs reuse the fixed jitter seed, so they repeat the §3 jitter test (same CVs) with packets recorded. Both detectors caught 3/3, for different reasons: our rule on timing, Suricata on simulator artifacts.
- **Not compared yet:**
  - Suricata on the Friday and Monday PCAPs.
  - A beacon with TLS and a normal User-Agent.

## 6. Privacy and failure checks

Run on 2026-11-16 in the testbed. The engine keeps only header fields of each packet, opens no network connections, and writes files only when `--record-dir` is given. These checks test those claims.

| Check | Method | Result |
|---|---|---|
| Packet contents are not stored | Engine run with flow recording on (the most it ever writes). The host sent 3 HTTP requests to the VM with a unique string in the URL, a header, and the body. All engine output (stdout, `engine_events.jsonl`, `flows.jsonl`) was searched for the string. | **0 hits.** The engine recorded 6 flows to the VM's port 443 (each request plus the FIN tail that CICFlowMeter's rules split off), so it saw the traffic. The VM's request log had the string 3 times (control). |
| No outbound connections | TCP connections and UDP endpoints owned by the engine processes, checked while it was capturing | **TCP 0, UDP 0** |
| Default run writes no files | File list of the `monitoring` folder before and after a 30 s run without `--record-dir` | **0 changed files** |
| Wrong interface name | `--iface` set to a name that does not exist | Engine exits with an error that lists the available interfaces. The console view shows NOT PROTECTED. |

Not tested: losing the capture interface while the engine runs (e.g., the adapter is disabled). The engine reports a `capture.error` event when the capture thread fails, but whether Npcap fails in that case, or keeps running with no packets, has not been checked.

## 7. Caveats

- The scan test in §3 ② is a preliminary run: the Windows firewall filtered every port, and only 3 runs were done per scan type.
- §3 ③ ran one run per jitter level, on a beacon we had already used in earlier tests.
- Only 3 of 8 testbed runs have packet recordings, so the Suricata comparison is small.
- The periodic rule's false alarms are measured on CICIDS2017 (§4) but not yet on a real home PC.
- Capture loss during a run (§6) is untested.

## 8. Next

1. **Normal-use run on a real PC (2 h, VPN off):** false alarms and resource use under everyday activity. Normal-use runs save no packets.
   ```
   python testbed/host/run_experiment.py --iface Wi-Fi normal --minutes 120 --activity "web, streaming"
   ```
2. **Official measurements** for the P3 tables: scan with 10 repeats per type, and beacon. Record packets (`--pcap-iface`) so Suricata can be run on the same traffic.
3. **UI:** alert kinds are `port_scan`, `botnet_beacon`, and `periodic_beacon`. Show `periodic_beacon` as "needs review". Show "not protected" when heartbeats stop or a `capture.error` event arrives.
4. **Future work (after P3):**
   - Reduce periodic-rule false alarms with additional evidence (rare destination, ML suspicion), tuned on Monday and tested on Friday.
   - Suricata on the Friday/Monday PCAPs. A fair beacon test with a realistic User-Agent and TLS.
   - Bot data from more families (e.g., CSE-CIC-IDS2018), evaluated leave-one-family-out.
   - ML on multi-flow features (interval statistics per host pair) instead of single flows.
