@'

# PhishHunt ML Diagnostics

This folder contains supporting scripts used during development,
testing, dataset inspection, and model evaluation.

These scripts are not part of the production prediction pipeline.

## Categories

- Dataset checks: duplicates, domains, and training data inspection.
- Model evaluation: domain split and existing model evaluation.
- Feature comparison: checking feature extraction consistency.
- Model comparison: comparing experimental models.
- URL tests: testing known URLs against the model.

## Running

Run commands from the project root, for example:

python -m backend.ml.diagnostics.check_dataset_duplicates
python -m backend.ml.diagnostics.evaluate_existing_model

The dataset must be available at dataset/urls_large.csv.

## Production files

The production prediction pipeline remains in backend/ml:

- predict.py
- train_model.py
- phishhunt_model.pkl
  '@ | Set-Content ".\backend\ml\diagnostics\README.md"
