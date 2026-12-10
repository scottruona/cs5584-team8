# Results: 20261111-235513_scan

| Scenario | Detected / valid runs | Invalid | Mean latency (s) | Max latency (s) |
|---|---:|---:|---:|---:|
| scan_connect | 3 / 3 | 0 | 2.1 | 2.1 |
| scan_syn | 3 / 3 | 0 | 1.5 | 1.7 |

- Engine: 148 events, 2400 flows, 6 alerts over 696 s
- Alerts matching no run: 0 (0.00 per hour)
- VM clock offset: +0.498 s
- CPU avg 0.01%, max 0.12%, RSS max 233 MB (138 samples)

Flows per run (Bot model = per-flow ML; P2 = comparison only, never alerted):

| Run | Flows | 1-packet | Bot model suspicious / scored | Bot max score | P2 threat / flows | P2 first verdict (s) |
|---|---:|---:|---:|---:|---:|---:|
| syn_01 | 400 | 400 | 0 / 0 | - | 34 / 400 | 120.5 |
| syn_02 | 400 | 400 | 0 / 0 | - | 34 / 400 | 120.3 |
| syn_03 | 400 | 400 | 0 / 0 | - | 34 / 400 | 120.3 |
| connect_01 | 400 | 393 | 0 / 7 | 0.000 | 34 / 400 | 122.2 |
| connect_02 | 400 | 392 | 0 / 8 | 0.000 | 34 / 400 | 119.8 |
| connect_03 | 400 | 395 | 0 / 5 | 0.000 | 34 / 400 | 121.8 |
