# Results: 20261109-231250_scan

| Scenario | Detected / valid runs | Invalid | Mean latency (s) | Max latency (s) |
|---|---:|---:|---:|---:|
| scan_connect | 0 / 1 | 0 | - | - |
| scan_syn | 1 / 1 | 0 | 1.7 | 1.7 |

- Engine: 13 events, 120 flows, 1 alerts over 45 s
- Alerts matching no run: 0 (0.00 per hour)
- VM clock offset: +0.027 s
- CPU avg 0.00%, max 0.04%, RSS max 92 MB (8 samples)

Flows per run (Bot model = per-flow ML; P2 = comparison only, never alerted):

| Run | Flows | 1-packet | Bot model suspicious / scored | Bot max score | P2 threat / flows | P2 first verdict (s) |
|---|---:|---:|---:|---:|---:|---:|
| syn_01 | 60 | 60 | 0 / 0 | - | - / - | - |
| connect_01 | 60 | 53 | 0 / 0 | - | - / - | - |
