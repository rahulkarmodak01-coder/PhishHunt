import pandas as pd
import joblib
from pathlib import Path
import tldextract
from urllib.parse import urlparse
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import accuracy_score, classification_report

from backend.ml.predict_candidate import extract_features, FEATURE_NAMES

BASE_DIR = Path(__file__).resolve().parents[3]
DATASET = BASE_DIR / "dataset" / "urls_large.csv"

df = pd.read_csv(DATASET).drop_duplicates("url").reset_index(drop=True)

print("Extracting candidate features...")
X = pd.DataFrame(
    [extract_features(url) for url in df["url"]],
    columns=FEATURE_NAMES
)
y = df["label"].astype(int)

extractor = tldextract.TLDExtract(
    include_psl_private_domains=True,
    suffix_list_urls=()
)

def registered_domain(url):
    parsed = urlparse(url if "://" in url else "http://" + url)
    hostname = (parsed.hostname or "").lower()
    return extractor(hostname).top_domain_under_public_suffix or hostname

groups = df["url"].astype(str).apply(registered_domain)

_, test_indices = next(
    GroupShuffleSplit(
        n_splits=1,
        test_size=0.20,
        random_state=42
    ).split(X, y, groups=groups)
)

X_test = X.iloc[test_indices]
y_test = y.iloc[test_indices]

models = {
    "EXISTING MODEL": BASE_DIR / "backend" / "ml" / "phishhunt_model.pkl",
    "CANDIDATE MODEL": BASE_DIR / "backend" / "ml" / "phishhunt_model_www_normalized_candidate.pkl"
}

for name, path in models.items():
    print("\n" + "=" * 45)
    print(name)
    model = joblib.load(path)
    predictions = model.predict(X_test)

    print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")
    print(classification_report(
        y_test,
        predictions,
        target_names=["LEGITIMATE", "PHISHING"]
    ))

