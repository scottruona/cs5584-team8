# Results: 20261112-002442_beacon

| Scenario | Detected / valid runs | Invalid | Mean latency (s) | Max latency (s) |
|---|---:|---:|---:|---:|
| beacon_443 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443 [periodic_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req0_resp0 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req0_resp0 [periodic_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req0_resp100 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req0_resp100 [periodic_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req0_resp29 [botnet_beacon] | 1 / 1 | 0 | 8.5 | 8.5 |
| beacon_443_req0_resp29 [periodic_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req0_resp400 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req0_resp400 [periodic_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req1000_resp1000 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req1000_resp1000 [periodic_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req300_resp29 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req300_resp29 [periodic_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req300_resp300 [botnet_beacon] | 0 / 1 | 0 | - | - |
| beacon_443_req300_resp300 [periodic_beacon] | 0 / 1 | 0 | - | - |

- Engine: 30 events, 138 flows, 1 alerts over 132 s
- Alerts matching no run: 0 (0.00 per hour)
- VM clock offset: +0.003 s
- CPU avg 0.02%, max 0.04%, RSS max 228 MB (26 samples)

Flows per run (Bot model = per-flow ML; P2 = comparison only, never alerted):

| Run | Flows | 1-packet | Bot model suspicious / scored | Bot max score | P2 threat / flows | P2 first verdict (s) |
|---|---:|---:|---:|---:|---:|---:|
| beacon_443_01 | 18 | 6 | 0 / 12 | 0.000 | 0 / 18 | - |
| beacon_443_req0_resp0_01 | 12 | 0 | 0 / 12 | 0.034 | 0 / 12 | - |
| beacon_443_req0_resp100_01 | 18 | 6 | 0 / 12 | 0.000 | 0 / 18 | - |
| beacon_443_req0_resp400_01 | 18 | 6 | 0 / 12 | 0.000 | 0 / 18 | - |
| beacon_443_req300_resp300_01 | 18 | 6 | 0 / 12 | 0.000 | 0 / 18 | - |
| beacon_443_req1000_resp1000_01 | 18 | 6 | 0 / 12 | 0.000 | 0 / 18 | - |
| beacon_443_req0_resp29_01 | 18 | 6 | 6 / 12 | 0.115 | 0 / 18 | - |
| beacon_443_req300_resp29_01 | 18 | 6 | 6 / 12 | 0.163 | 0 / 18 | - |
