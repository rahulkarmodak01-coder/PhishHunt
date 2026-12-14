# PhishHunt ML Diagnostics

This directory contains diagnostic, testing, and evaluation scripts developed during the development of PhishHunt.

These scripts help inspect datasets, evaluate model performance, verify feature extraction, compare experimental models, and test URL classification results.

The diagnostic scripts are intended for development and testing purposes. They are not part of the production prediction pipeline.

---

## Directory Contents

| File                          | Purpose                                                                     |
| ----------------------------- | --------------------------------------------------------------------------- |
| `check_dataset_duplicates.py` | Identifies duplicate URLs in the dataset and checks for conflicting labels. |
| `check_domain_overlap.py`     | Examines domain overlap between dataset partitions.                         |
| `check_exact_domains.py`      | Inspects exact-domain occurrences and their associated labels.              |
| `compare_known_features.py`   | Compares feature extraction results for known URLs.                         |
| `compare_models.py`           | Compares model performance and experimental model candidates.               |
| `dataset_diagnostic.py`       | Performs general dataset quality diagnostics.                               |
| `evaluate_domain_split.py`    | Evaluates model performance using domain-based data splitting.              |
| `evaluate_existing_model.py`  | Evaluates the currently available production model.                         |
| `inspect_training_data.py`    | Inspects training data and its characteristics.                             |
| `test_known_urls.py`          | Tests known URLs against the trained model.                                 |
| `README.md`                   | Documentation for the diagnostic tools.                                     |
| `__init__.py`                 | Marks this directory as a Python package.                                   |

---

## Categories of Diagnostics

### 1. Dataset Analysis

These scripts examine the quality and structure of the training dataset.

- Duplicate URL detection.
- Conflicting label identification.
- Domain distribution inspection.
- Dataset quality checks.
- Training data inspection.

### 2. Model Evaluation

These scripts help evaluate the performance of the trained model.

- Existing production model evaluation.
- Domain-based validation.
- Model performance comparison.
- Experimental model analysis.

### 3. Feature Extraction Verification

These scripts help verify that the feature extraction logic used during training and prediction remains consistent.

They also support testing of known URLs and inspection of extracted URL characteristics.

### 4. URL Testing

The URL testing scripts provide a way to examine model predictions using selected known URLs.

These tests are useful for checking expected classification behavior and identifying potential inconsistencies.

---

## Running Diagnostic Scripts

Run commands from the root directory of the PhishHunt project.

### Dataset Duplicate Analysis

```bash
python -m backend.ml.diagnostics.check_dataset_duplicates
```

### Dataset Domain Overlap

```bash
python -m backend.ml.diagnostics.check_domain_overlap
```

### Dataset Quality Diagnostics

```bash
python -m backend.ml.diagnostics.dataset_diagnostic
```

### Existing Model Evaluation

```bash
python -m backend.ml.diagnostics.evaluate_existing_model
```

### Domain-Based Model Evaluation

```bash
python -m backend.ml.diagnostics.evaluate_domain_split
```

### Training Data Inspection

```bash
python -m backend.ml.diagnostics.inspect_training_data
```

### Known URL Testing

```bash
python -m backend.ml.diagnostics.test_known_urls
```

Other scripts in this directory can be executed using the same Python module execution approach.

---

## Dataset Requirements

Some diagnostic scripts require the original training dataset.

The expected dataset location is:

```text
dataset/urls_large.csv
```

The dataset is not included in the public GitHub repository.

Users who want to run dataset-related diagnostics must obtain the required dataset separately and place it in the expected project directory.

---

## Production ML Pipeline

The production machine learning pipeline is maintained separately in:

```text
backend/ml/
```

The main production files are:

| File                  | Purpose                                                                  |
| --------------------- | ------------------------------------------------------------------------ |
| `predict.py`          | Extracts URL features and generates predictions using the trained model. |
| `train_model.py`      | Trains the main PhishHunt machine learning model.                        |
| `phishhunt_model.pkl` | Serialized production machine learning model.                            |
| `download_dataset.py` | Utility for downloading the training dataset.                            |

The production prediction pipeline uses `predict.py` and `phishhunt_model.pkl`.

The diagnostic scripts do not replace or modify the production prediction pipeline during normal execution.

---

## Important Notes

- Diagnostic scripts are intended for development, testing, and evaluation.
- Some scripts require a locally available dataset.
- Experimental model comparisons do not automatically change the production model.
- The production model should only be replaced after appropriate evaluation and testing.
- Run all commands from the root directory of the PhishHunt project.
- Keep experimental model files separate from production model files.

---

## Project Information

**Project:** PhishHunt

**Component:** Machine Learning Diagnostics

**Technology:** Python

**Parent Directory:** `backend/ml/`

**Purpose:** Dataset inspection, feature verification, model evaluation, and URL testing.

---

_PhishHunt — Detect. Analyze. Stay Protected._
