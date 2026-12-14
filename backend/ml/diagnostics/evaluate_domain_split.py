from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

from backend.ml.predict import extract_features, FEATURE_NAMES


BASE_DIR = Path(__file__).resolve().parents[3]
DATASET_PATH = BASE_DIR / "dataset" / "urls_large.csv"


print("Loading dataset...")

data = pd.read_csv(DATASET_PATH)


def get_hostname(url):
    try:
        parsed = urlparse(
            url if "://" in url else "http://" + url
        )
        return (parsed.hostname or "").lower()
    except Exception:
        return ""


print("Extracting hostnames...")

groups = data["url"].astype(str).apply(get_hostname)

print("Extracting features...")

X = pd.DataFrame(
    [extract_features(url) for url in data["url"]],
    columns=FEATURE_NAMES
)

y = data["label"]


print("\nSplitting by hostname...")

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_indices, test_indices = next(
    splitter.split(X, y, groups=groups)
)

X_train = X.iloc[train_indices]
X_test = X.iloc[test_indices]

y_train = y.iloc[train_indices]
y_test = y.iloc[test_indices]

train_groups = set(groups.iloc[train_indices])
test_groups = set(groups.iloc[test_indices])

print("Training URLs:", len(X_train))
print("Testing URLs:", len(X_test))

print("Training hostnames:", len(train_groups))
print("Testing hostnames:", len(test_groups))

print(
    "Hostname overlap:",
    len(train_groups.intersection(test_groups))
)

print("\nTraining label distribution:")
print(y_train.value_counts())

print("\nTesting label distribution:")
print(y_test.value_counts())


print("\nTraining experimental model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)


print("\nEvaluating model...")

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\n" + "=" * 60)
print("DOMAIN-BASED EVALUATION RESULTS")
print("=" * 60)

print(f"\nAccuracy: {accuracy * 100:.2f}%")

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

print("\nConfusion Matrix:")

print(
    confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    )
)

print("\nExperimental evaluation completed.")
