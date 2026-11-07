# Baseline Results

Run date: 2026-10-12

The model used 360,896 rows. Each original label was limited to 200,000 rows.
The split used 80% for training and 20% for testing with random state 42.

The active classes were BENIGN, Bot, and PortScan. DoS, DDoS, and Infiltration
were disabled for this run.

## Algorithm comparison

Both models used the same sampled rows, features, train/test split, and random
state.

| Metric | Decision Tree | Random Forest |
| --- | ---: | ---: |
| Accuracy | 0.9959 | 0.9961 |
| Balanced accuracy | 0.9959 | 0.9960 |
| Precision | 0.9951 | 0.9956 |
| Recall | 0.9957 | 0.9955 |
| F1 | 0.9954 | 0.9956 |
| ROC AUC | 0.9974 | 0.9995 |
| Average precision | 0.9955 | 0.9990 |

Decision Tree had the lower F1 score, so it is the official baseline for the
next experiments. The saved Decision Tree model is about 151 KB. The 200-tree
Random Forest model is about 21.9 MB.

## Selected baseline: Decision Tree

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

- True negatives: 39,844
- False positives: 157
- False negatives: 138
- True positives: 32,041

## Scenario result

| Scenario | Test rows | Detection rate |
| --- | ---: | ---: |
| Bot | 393 | 0.7837 |
| PortScan | 31,786 | 0.9983 |

The benign false-positive rate was 0.0039 on 40,001 test rows.

## Interpretation

This is an internal baseline, not a production security result. The random row
split can place flows from the same capture in both sets. Destination port can
also act as a shortcut for this dataset.

The high overall F1 is mostly driven by PortScan. Decision Tree detected 78.37%
of the Bot test rows, while Random Forest detected 76.59%. The dataset contains
only 1,966 Bot rows before the split, so F1 alone should not be used to judge
future improvements. Bot detection rate and benign false-positive rate must also
be reported.

The next evaluation should use more endpoint-malware traffic from different
computers, networks, and dates.
