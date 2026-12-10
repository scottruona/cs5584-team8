# Results: 20261116-224412_beacon

| Scenario | Detected / valid runs | Invalid | Mean latency (s) | Max latency (s) |
|---|---:|---:|---:|---:|
| beacon_443_jitter0.6 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_jitter0.6 [periodic_beacon] | 1 / 1 | 0 | 93.5 | 93.5 |

- Engine: 46 events, 53 flows, 1 alerts over 214 s
- Alerts matching no run: 0 (0.00 per hour)
- VM clock offset: +0.008 s
- CPU avg 0.00%, max 0.04%, RSS max 226 MB (42 samples)

Flows per run (Bot model = per-flow ML; P2 = comparison only, never alerted):

| Run | Flows | 1-packet | Bot model suspicious / scored | Bot max score | P2 threat / flows | P2 first verdict (s) |
|---|---:|---:|---:|---:|---:|---:|
| beacon_443_jitter0.6_01 | 53 | 17 | 0 / 36 | 0.000 | 0 / 53 | - |
