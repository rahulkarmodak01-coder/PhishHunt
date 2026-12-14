
from pathlib import Path

import joblib
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)
from sklearn.model_selection import train_test_split

from backend.ml.predict import extract_features, FEATURE_NAMES


BASE_DIR = Path(__file__).resolve().parents[3]

DATASET_PATH = BASE_DIR / "dataset" / "urls_large.csv"
MODEL_PATH = BASE_DIR / "backend" / "ml" / "phishhunt_model.pkl"


print("Loading dataset...")
data = pd.read_csv(DATASET_PATH)

print("Dataset rows:", len(data))
print("Loading existing model...")

model = joblib.load(MODEL_PATH)

print("\nExtracting URL features...")

feature_rows = [
    extract_features(url)
    for url in data["url"]
]

X = pd.DataFrame(feature_rows, columns=FEATURE_NAMES)
y = data["label"].astype(int)

# Use the same split configuration as the training script.
_, X_test, _, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("Test samples:", len(X_test))
print("\nPredicting...")

predictions = model.predict(X_test)

print("\n" + "=" * 50)
print("EXISTING MODEL EVALUATION")
print("=" * 50)

print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        labels=[0, 1],
        target_names=["LEGITIMATE", "PHISHING"],
        zero_division=0
    )
)

print("Confusion Matrix:")
print(confusion_matrix(y_test, predictions, labels=[0, 1]))

print("\nEvaluation completed. Original model was not modified.")

