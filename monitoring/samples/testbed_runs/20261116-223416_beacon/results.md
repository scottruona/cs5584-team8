# Results: 20261116-223416_beacon

| Scenario | Detected / valid runs | Invalid | Mean latency (s) | Max latency (s) |
|---|---:|---:|---:|---:|
| beacon_443 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443 [periodic_beacon] | 1 / 1 | 0 | 50.5 | 50.5 |

- Engine: 44 events, 54 flows, 1 alerts over 201 s
- Alerts matching no run: 0 (0.00 per hour)
- VM clock offset: +0.003 s
- CPU avg 0.00%, max 0.02%, RSS max 226 MB (39 samples)

Flows per run (Bot model = per-flow ML; P2 = comparison only, never alerted):

| Run | Flows | 1-packet | Bot model suspicious / scored | Bot max score | P2 threat / flows | P2 first verdict (s) |
|---|---:|---:|---:|---:|---:|---:|
| beacon_443_01 | 54 | 18 | 0 / 36 | 0.000 | 0 / 54 | - |
