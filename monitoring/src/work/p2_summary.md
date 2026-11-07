# Phase 2 Summary: CICIDS2017 Home-PC Traffic Baseline

## 1. Objective

This phase created a reproducible machine-learning baseline for the Home Net
Scan monitoring engine. The target user is a non-expert using a normal personal
computer. The model should classify a network flow as either:

- `0`: benign traffic
- `1`: potentially dangerous traffic

The baseline is not intended to be a production intrusion detection model. It
is a fixed reference that later models can improve upon under the same data,
feature, split, and metric conditions.

## 2. Project output

The offline training code is located in:

```text
monitoring/src/work/
├── baseline.py
├── README.md
├── RESULTS.md
└── p2_summary.md
```

Generated models are stored in `monitoring/model_artifacts/`. Generated JSON
evaluation reports are stored in `monitoring/reports/`. Dataset CSV files,
trained models, and generated reports are ignored by Git because they are local
or generated artifacts. The code and Markdown result summaries remain in the
repository.

The Python environment was configured through `monitoring/pyproject.toml` with
the following ML dependencies:

- pandas
- NumPy
- scikit-learn
- joblib

An editable installation creates `src/home_net_monitor.egg-info/`. That folder
is generated package metadata and should not be edited manually.

## 3. Dataset

The experiment uses the local CICIDS2017 MachineLearningCSV files in:

```text
monitoring/datasets/
```

CICIDS2017 contains labeled benign and malicious network flows generated in a
controlled test environment. The official dataset includes normal user
profiles and attack types such as brute force, web attacks, DoS, DDoS,
infiltration, botnet activity, and scanning.

Official dataset page:

<https://www.unb.ca/cic/datasets/ids-2017.html>

The dataset is useful for an internal baseline because it provides labeled flow
features. It does not represent current, uncontrolled home-PC traffic and must
not be treated as production evidence.

## 4. Scenario-selection history

### 4.1 Initial broad selection

The first experiment selected the following labels:

- BENIGN
- Bot
- PortScan
- DDoS
- DoS Hulk
- DoS GoldenEye
- DoS slowloris
- DoS Slowhttptest
- Infiltration

The original reasoning was:

- Bot directly represents traffic from a compromised endpoint.
- PortScan can represent incoming reconnaissance or scanning initiated by an
  infected endpoint.
- DoS and DDoS provide abnormal traffic-volume and connection patterns.
- Infiltration is conceptually close to activity from a compromised internal
  computer.

FTP/SSH Patator, web attacks, and Heartbleed were excluded:

- FTP and SSH brute-force scenarios mainly target publicly available login
  services, which a normal home PC usually does not operate.
- Web attacks mainly target a web server.
- Heartbleed targets a specific vulnerable TLS implementation and has too few
  CICIDS2017 rows for a useful supervised evaluation.

### 4.2 Revision to a home-PC-focused scope

The scenario scope was later questioned because CICIDS2017 DoS and DDoS flows
mainly describe traffic against a service or server. That victim-side pattern
is less direct for an endpoint-focused tool intended to determine whether a
normal PC is behaving dangerously.

The active scenarios were therefore reduced to:

- BENIGN
- Bot
- PortScan

This choice focuses the baseline on:

- compromised endpoint communication through the Bot label;
- reconnaissance or infected-host scanning behavior through PortScan;
- normal desktop traffic through BENIGN.

Infiltration is relevant in principle, but CICIDS2017 contains only 36 labeled
Infiltration rows in the local CSV files. It was disabled because a test result
based on only a few rows would not be statistically useful.

The unused DoS, DDoS, and Infiltration file and label declarations were not
deleted. They remain commented out in `baseline.py` so a broader network IDS
experiment can enable them later.

### 4.3 Active dataset files

The current baseline reads only:

```text
Monday-WorkingHours.pcap_ISCX.csv
Friday-WorkingHours-Morning.pcap_ISCX.csv
Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
```

These files provide the active BENIGN, Bot, and PortScan rows.

## 5. Feature design

CICIDS2017 provides approximately 80 CICFlowMeter fields. The baseline does not
use the entire feature set. It uses the same four values that the current live
`BasicFeatureExtractor` can produce:

| Model feature | CICIDS2017 calculation |
| --- | --- |
| `packet_count` | `Total Fwd Packets + Total Backward Packets` |
| `byte_count` | `Total Length of Fwd Packets + Total Length of Bwd Packets` |
| `bytes_per_packet` | `byte_count / max(packet_count, 1)` |
| `destination_port` | `Destination Port` |

This decision makes the offline model compatible with the current monitoring
engine. A model trained on all CICFlowMeter columns might produce a better
dataset score, but it would not be deployable until the live packet-capture code
reproduced every training feature with the same definitions and time windows.

Using only four features is therefore an intentional deployability constraint.

## 6. Data-loading and preprocessing pipeline

The training script performs the following steps:

1. It opens only the active CICIDS2017 CSV files.
2. It reads the files in chunks of 100,000 rows to limit memory usage.
3. It strips whitespace from CSV column names.
4. It keeps only the raw columns needed to build the four live features and the
   label.
5. It converts raw feature fields to numeric values.
6. It replaces positive and negative infinity with missing values.
7. It removes selected rows that cannot produce all four valid features.
8. It maps BENIGN to binary target `0`.
9. It maps Bot and PortScan to binary target `1`.
10. It uses deterministic random-priority sampling to cap each original label
    at 200,000 rows.
11. It shuffles the retained dataset using random state 42.

The current retained distribution is:

| Original label | Retained rows |
| --- | ---: |
| BENIGN | 200,000 |
| Bot | 1,966 |
| PortScan | 158,930 |
| **Total** | **360,896** |

## 7. Train/test split

The model uses an 80/20 random split:

- training rows: 288,716
- test rows: 72,180
- random state: 42
- stratification key: original scenario label

Stratifying by the original label ensures that BENIGN, Bot, and PortScan appear
in both partitions with approximately the same proportions.

Stratification does not balance the classes, and it does not prevent flows from
the same capture session from appearing in both train and test data. The random
row split is therefore an optimistic internal baseline.

## 8. Algorithms and replaceable model factory

The data pipeline is independent of the classifier. `build_classifier()` in
`baseline.py` creates a model selected by the `--algorithm` option.

Supported algorithms:

```text
hist_gradient_boosting
random_forest
decision_tree
```

All algorithms receive the same sampled data, feature order, split, labels, and
metrics. This isolates the classifier as the experimental variable.

### 8.1 HistGradientBoostingClassifier

Configuration used:

- learning rate: 0.08
- maximum iterations: 150
- maximum leaf nodes: 31
- L2 regularization: 1.0
- class weight: balanced
- random state: 42

### 8.2 RandomForestClassifier

Configuration used:

- estimators: 200
- maximum depth: unlimited
- minimum samples per leaf: 1
- class weight: balanced per bootstrap sample
- parallel jobs: all available cores
- random state: 42

### 8.3 DecisionTreeClassifier

Configuration used:

- maximum depth: unlimited
- minimum samples per leaf: 1
- class weight: balanced
- random state: 42

Decision Tree is currently the default CLI algorithm.

## 9. Evaluation metrics

The script reports:

- accuracy;
- balanced accuracy;
- positive-class precision;
- positive-class recall;
- F1;
- ROC AUC;
- average precision;
- confusion matrix;
- per-scenario detection rate;
- BENIGN false-positive rate.

Accuracy and global F1 are not sufficient for this dataset because PortScan has
far more rows than Bot. Bot detection and the benign false-positive rate are
required companion metrics.

## 10. Experiment history and measured results

### 10.1 Pipeline smoke test

Before full training, the complete data-to-artifact path was tested with a cap
of 1,000 rows per label and 10 boosting iterations. The smoke run used 8,036
rows and successfully produced a model and JSON report.

The smoke-test scores were:

| Metric | Score |
| --- | ---: |
| Accuracy | 0.9664 |
| Balanced accuracy | 0.9379 |
| Precision | 0.9857 |
| Recall | 0.9759 |
| F1 | 0.9807 |
| ROC AUC | 0.9842 |
| Average precision | 0.9973 |

The temporary smoke artifacts were removed after validation.

### 10.2 Initial broad-scenario Gradient Boosting result

The first full run included BENIGN, Bot, PortScan, DDoS, four DoS variants, and
Infiltration. It trained on 710,547 retained rows.

| Metric | Score |
| --- | ---: |
| Accuracy | 0.9866 |
| Balanced accuracy | 0.9849 |
| Precision | 0.9925 |
| Recall | 0.9888 |
| F1 | 0.9906 |
| ROC AUC | 0.9983 |
| Average precision | 0.9991 |

Per-scenario results showed why one global score was misleading:

| Scenario | Test rows | Result |
| --- | ---: | ---: |
| BENIGN | 40,000 | 1.90% false-positive rate |
| Bot | 393 | 64.63% detection |
| DDoS | 25,606 | 99.87% detection |
| DoS GoldenEye | 2,059 | 96.79% detection |
| DoS Hulk | 40,000 | 98.04% detection |
| DoS Slowhttptest | 1,100 | 97.18% detection |
| DoS slowloris | 1,159 | 97.07% detection |
| Infiltration | 7 | 14.29% detection |
| PortScan | 31,786 | 99.84% detection |

The large DoS, DDoS, and PortScan groups dominated the global score, while the
endpoint-relevant Bot and Infiltration groups were much weaker. This result
supported narrowing the scenario scope.

### 10.3 Bot/PortScan Gradient Boosting result

After the scenario revision, Gradient Boosting was retrained on 360,896 rows.

| Metric | Score |
| --- | ---: |
| Accuracy | 0.9954 |
| Balanced accuracy | 0.9954 |
| Precision | 0.9946 |
| Recall | 0.9951 |
| F1 | 0.9948 |
| ROC AUC | 0.9998 |
| Average precision | 0.9997 |

Scenario results:

- Bot detection rate: 67.43%
- PortScan detection rate: 99.91%
- BENIGN false-positive rate: 0.43%

The reduced scope improved global metrics and the benign false-positive rate,
but Bot remained much harder than PortScan.

### 10.4 Random Forest result

Random Forest was trained with the same 360,896 rows and split.

| Metric | Score |
| --- | ---: |
| Accuracy | 0.9961 |
| Balanced accuracy | 0.9960 |
| Precision | 0.9956 |
| Recall | 0.9955 |
| F1 | 0.9956 |
| ROC AUC | 0.9995 |
| Average precision | 0.9990 |

Confusion matrix:

- true negatives: 39,861
- false positives: 140
- false negatives: 144
- true positives: 32,035

Scenario results:

- Bot detection rate: 76.59%
- PortScan detection rate: 99.84%
- BENIGN false-positive rate: 0.35%

The serialized 200-tree model is approximately 21.9 MB.

### 10.5 Decision Tree result

Decision Tree was trained with the same 360,896 rows and split.

| Metric | Score |
| --- | ---: |
| Accuracy | 0.9959 |
| Balanced accuracy | 0.9959 |
| Precision | 0.9951 |
| Recall | 0.9957 |
| F1 | 0.9954 |
| ROC AUC | 0.9974 |
| Average precision | 0.9955 |

Confusion matrix:

- true negatives: 39,844
- false positives: 157
- false negatives: 138
- true positives: 32,041

Scenario results:

- Bot detection rate: 78.37%
- PortScan detection rate: 99.83%
- BENIGN false-positive rate: 0.39%

The serialized Decision Tree model is approximately 151 KB.

### 10.6 Model comparison

| Metric | Gradient Boosting | Decision Tree | Random Forest |
| --- | ---: | ---: | ---: |
| Accuracy | 0.9954 | 0.9959 | 0.9961 |
| Balanced accuracy | 0.9954 | 0.9959 | 0.9960 |
| Precision | 0.9946 | 0.9951 | 0.9956 |
| Recall | 0.9951 | 0.9957 | 0.9955 |
| F1 | 0.9948 | 0.9954 | 0.9956 |
| ROC AUC | 0.9998 | 0.9974 | 0.9995 |
| Bot detection | 67.43% | 78.37% | 76.59% |
| BENIGN false-positive rate | 0.43% | 0.39% | 0.35% |

The requested baseline-selection rule compared Random Forest and Decision Tree
and selected the lower F1. Decision Tree had F1 0.9954 versus Random Forest F1
0.9956, so Decision Tree became the official baseline.

Gradient Boosting had an even lower historical F1 of 0.9948. It was not part of
the final two-model selection rule. Decision Tree is still a reasonable
baseline because it is the simplest of the compared models, has the smallest
artifact, and makes a clear reference for later ensemble models.

The project should not intentionally degrade a model to obtain a low baseline.
A baseline should instead be simple, reproducible, and frozen before future
experiments.

## 11. Official baseline

The official baseline is:

```text
Algorithm: DecisionTreeClassifier
F1: 0.9954
Bot detection rate: 78.37%
PortScan detection rate: 99.83%
BENIGN false-positive rate: 0.39%
```

Canonical artifacts:

```text
model_artifacts/cicids2017_home_pc_baseline.joblib
reports/cicids2017_home_pc_baseline_metrics.json
```

The canonical model bundle records `algorithm = decision_tree` and schema
version 2.

## 12. Data-imbalance analysis

### 12.1 Binary balance

After mapping Bot and PortScan to one dangerous class, the binary distribution
is:

| Binary class | Rows |
| --- | ---: |
| BENIGN | 200,000 |
| Potentially dangerous | 160,896 |

The binary ratio is approximately 55:45. This is not a severe binary-class
imbalance.

### 12.2 Scenario imbalance

Inside the dangerous class, the distribution is:

| Attack scenario | Rows |
| --- | ---: |
| Bot | 1,966 |
| PortScan | 158,930 |

PortScan has about 81 times more rows than Bot. This is the important imbalance
for the intended home-PC use case.

The models currently use binary class weights:

- Decision Tree: `class_weight="balanced"`
- Random Forest: `class_weight="balanced_subsample"`
- Gradient Boosting: `class_weight="balanced"`

These settings balance BENIGN against the combined dangerous class. They do not
balance Bot against PortScan because both use target value `1`.

Stratified splitting also does not solve imbalance. It only preserves the same
scenario proportions in train and test data.

The effect is visible in the metrics: PortScan detection is approximately
99.8%, while Bot detection remains between 67% and 78% depending on the model.
The very large PortScan group makes global F1 look better than performance on
endpoint compromise.

## 13. Imbalance mitigation strategies

### 13.1 Scenario-aware sample weights

The preferred first experiment is to assign training weights based on the
original scenario rather than only the binary target.

Conceptual example:

```python
scenario_weight = {
    "BENIGN": 1.0,
    "PortScan": 1.0,
    "Bot": 10.0,
}
```

The weights can be passed to `model.fit(..., sample_weight=weights)` for all
three supported classifiers.

Bot should not receive a full inverse-frequency weight without a cap. Its small
sample count would create a very large weight and could cause the model to
memorize the limited CICIDS2017 Bot capture. A capped weight grid such as 2, 5,
10, and 20 should be evaluated on a validation set.

### 13.2 Random oversampling

Bot rows can be duplicated in the training partition only. This is simple but
can overfit repeated flows. Oversampling must never be performed before the
train/test split because duplicated examples could enter both partitions.

### 13.3 PortScan downsampling

The training partition can retain fewer PortScan rows. This reduces its
dominance and training cost, but it discards valid data and still does not add
new Bot behavior.

### 13.4 SMOTE or synthetic oversampling

SMOTE is not the preferred first method for these four features.
`destination_port` has discrete semantic meaning, and interpolating it can
create unrealistic values. Packet and byte count combinations can also become
invalid network flows.

If synthetic oversampling is tested, it must be applied only after splitting
the training data, and discrete or constrained features require special
handling.

### 13.5 More endpoint-malware data

Collecting or adding more diverse botnet and malware traffic is the most robust
long-term solution. Reweighting 1,966 flows cannot create new malware families,
devices, networks, or communication patterns.

### 13.6 Two-stage modeling

A future design could use:

1. a first model for BENIGN versus suspicious traffic;
2. a second model for suspicious scenario classification.

This would prevent PortScan from completely defining the shared dangerous
class. It adds operational complexity and should be attempted only after the
single binary baseline is frozen and externally evaluated.

## 14. Evaluation strategy for future improvements

Future experiments should keep the official baseline configuration unchanged
and compare new methods using the same frozen test data.

Every experiment should report at least:

- global F1;
- balanced accuracy;
- average precision;
- Bot detection rate;
- PortScan detection rate;
- BENIGN false-positive rate;
- confusion matrix;
- model size;
- inference time on the target PC.

For a non-expert consumer application, false positives are especially
important. Even a 0.39% flow-level false-positive rate can produce many alerts
when a computer generates thousands of flows. The UI should not turn every
positive flow into a user notification. Alerts should be aggregated by device,
destination, time window, and repeated behavior.

The test set must not be repeatedly used to select weights, depth, thresholds,
or features. A separate validation partition should be used for tuning, and the
test partition should remain untouched until a final comparison.

## 15. Known limitations

1. CICIDS2017 was produced in a controlled environment in 2017.
2. A random row split can place related flows from one capture in both train and
   test partitions.
3. Attack labels are strongly associated with particular files, days, and
   traffic-generation sessions.
4. Destination port can become a dataset-specific shortcut.
5. The current model uses only four flow features.
6. Bot has only 1,966 retained rows.
7. The test attack prevalence is much higher than traffic on a typical home PC.
8. The model has not been tested on live traffic from the Electron application.
9. The model has not been tested on a different IDS dataset.
10. Binary classification cannot explain the exact threat or guarantee that an
    unseen attack will be detected.

The measured scores should therefore be described as internal dataset scores,
not real-world security effectiveness.

## 16. Execution

From PowerShell:

```powershell
cd C:\Users\posjm\VT_Prj\NetworkSecurity\home_net_scan\cs5584-team8\monitoring
```

Create and install the environment if needed:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[ml,dev]"
```

Train the official Decision Tree baseline:

```powershell
.\.venv\Scripts\train-home-pc-baseline.exe
```

Train a selected algorithm:

```powershell
.\.venv\Scripts\train-home-pc-baseline.exe --algorithm decision_tree
.\.venv\Scripts\train-home-pc-baseline.exe --algorithm random_forest
.\.venv\Scripts\train-home-pc-baseline.exe --algorithm hist_gradient_boosting
```

Example parameter changes:

```powershell
.\.venv\Scripts\train-home-pc-baseline.exe `
  --algorithm random_forest `
  --n-estimators 300 `
  --max-depth 20 `
  --min-samples-leaf 2
```

Run tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

At the end of this phase, all six tests passed. Ruff checks and formatting
checks also passed for the baseline code and tests.

## 17. Recommended next steps

1. Freeze the current Decision Tree model, split seed, features, and metrics as
   Phase 2 baseline version 1.
2. Add a validation split instead of tuning on the test set.
3. Implement capped scenario-aware sample weights.
4. Compare Bot weights of 2, 5, 10, and 20.
5. Select a decision threshold using a target benign false-positive rate.
6. Report Bot recall and benign false-positive rate alongside every global
   score.
7. Measure model loading time, inference latency, and memory use on Windows and
   macOS.
8. Add traffic from additional botnet or endpoint-malware datasets.
9. Collect consented normal traffic from ordinary PCs for external evaluation.
10. Integrate the chosen model with the monitoring detector only after the live
    feature extractor produces exactly the same feature definitions.

## 18. Key conclusions from the question-and-answer process

- A broad IDS attack list is not automatically appropriate for a normal-PC
  product. Scenario selection must match the deployment target.
- CICIDS2017 DoS and DDoS were removed because their service/server-side context
  was less direct than Bot and PortScan for this baseline.
- Training on all CICFlowMeter columns would create a mismatch with the current
  live engine, so only four deployable features were used.
- Swapping classifiers without changing preprocessing or the split enables a
  fair algorithm comparison.
- Decision Tree was selected as the official baseline because it had the lower
  F1 of the requested Decision Tree/Random Forest comparison and is the simpler,
  smaller model.
- The dataset is reasonably balanced after binary mapping, but severely
  imbalanced between Bot and PortScan.
- Binary class weights do not solve Bot-versus-PortScan imbalance.
- A high overall F1 does not mean strong compromised-PC detection.
- Bot recall and benign false-positive rate are primary future metrics.
- Reweighting and oversampling can help, but more diverse endpoint-malware data
  is necessary for reliable progress.

