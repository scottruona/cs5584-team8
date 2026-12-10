# Results: 20261112-004733_beacon

| Scenario | Detected / valid runs | Invalid | Mean latency (s) | Max latency (s) |
|---|---:|---:|---:|---:|
| beacon_443_jitter0.3 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_jitter0.3 [periodic_beacon] | 1 / 1 | 0 | 52.0 | 52.0 |

- Engine: 45 events, 54 flows, 1 alerts over 207 s
- Alerts matching no run: 0 (0.00 per hour)
- VM clock offset: +0.014 s
- CPU avg 0.01%, max 0.04%, RSS max 226 MB (41 samples)

Flows per run (Bot model = per-flow ML; P2 = comparison only, never alerted):

| Run | Flows | 1-packet | Bot model suspicious / scored | Bot max score | P2 threat / flows | P2 first verdict (s) |
|---|---:|---:|---:|---:|---:|---:|
| beacon_443_jitter0.3_01 | 54 | 18 | 0 / 36 | 0.000 | 0 / 54 | - |
