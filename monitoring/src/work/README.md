# CICIDS2017 Home-PC Baseline

This experiment trains a binary classifier:

- `0`: benign traffic
- `1`: potentially dangerous traffic

## Selected scenarios

- `Bot`: A compromised PC may communicate with a botnet controller.
- `PortScan`: A PC may receive scans or scan other devices after infection.
- `BENIGN`: This is the normal traffic class.

Bot and PortScan are the most direct CICIDS2017 scenarios for this first home-PC
baseline. Bot represents an infected endpoint. PortScan represents incoming
reconnaissance or scanning activity from an infected endpoint.

## Excluded scenarios

- FTP and SSH Patator mainly target computers that run public login services.
- Web attacks mainly target web servers.
- Heartbleed targets a specific vulnerable TLS service and has too few rows.
- DoS and DDoS mainly represent traffic against a service or server in this
  dataset. They are disabled for this endpoint-focused baseline.
- Infiltration is relevant to a compromised PC, but it has only 36 rows and is
  disabled until a stronger evaluation dataset is available.

These exclusions keep the first baseline focused on traffic that is more useful
for a general home PC. They do not mean that the attacks are harmless.

## Features

The model uses the same four features as `BasicFeatureExtractor`:

- `packet_count`
- `byte_count`
- `bytes_per_packet`
- `destination_port`

The CICIDS2017 forward and backward counts are added together. This small feature
set makes the model usable by the current monitoring engine. A model trained on
all CICFlowMeter columns would require the live capture code to reproduce every
feature in exactly the same way.

## Train and evaluate

From the `monitoring` directory:

```powershell
python -m pip install -e ".[ml]"
train-home-pc-baseline --algorithm decision_tree
train-home-pc-baseline --algorithm random_forest
train-home-pc-baseline --algorithm hist_gradient_boosting
```

The `--algorithm` option changes only the classifier. Every algorithm uses the
same rows, feature set, split, random state, and metrics.

Decision Tree is the current official baseline and is the default algorithm.
It had the lower F1 score when compared with Random Forest under the same
conditions. Run `train-home-pc-baseline` without `--algorithm` to train it.

For a faster test run:

```powershell
train-home-pc-baseline --algorithm decision_tree --max-per-scenario 10000
```

Each command writes an algorithm-specific model and report. For example:

- `model_artifacts/cicids2017_home_pc_decision_tree.joblib`
- `reports/cicids2017_home_pc_decision_tree_metrics.json`

Random Forest uses 200 trees by default. Use `--n-estimators` to change it.
Decision Tree and Random Forest also support `--max-depth` and
`--min-samples-leaf`.

The default split is stratified by scenario. It is useful as a first baseline,
but rows from the same capture can appear in both train and test sets. The score
may therefore be optimistic. Test the final model on traffic from other devices,
networks, and dates before using it as a security decision.

See `RESULTS.md` for the measured baseline from this repository's local dataset.
See `p2_summary.md` for the full decision history, experiments, imbalance
analysis, limitations, and next-step plan.
