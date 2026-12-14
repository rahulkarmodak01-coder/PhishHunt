
import joblib
import pandas as pd

from backend.ml.predict import extract_features, FEATURE_NAMES

model = joblib.load("backend/ml/phishhunt_model.pkl")

urls = [
    "https://www.google.com",
    "https://www.microsoft.com",
    "https://github.com",
    "https://www.wikipedia.org",
    "https://web.whatsapp.com",
    "https://www.amazon.com",
    "https://www.apple.com",
    "https://www.python.org",
    "https://www.mozilla.org",
    "https://example.com",
]

features = pd.DataFrame(
    [extract_features(url) for url in urls],
    columns=FEATURE_NAMES
)

predictions = model.predict(features)
probabilities = model.predict_proba(features)

print("\nKNOWN URL TEST RESULTS")
print("=" * 75)

for url, prediction, probability in zip(
    urls, predictions, probabilities
):
    result = "PHISHING" if prediction == 1 else "LEGITIMATE"

    print("\nURL:", url)
    print("Prediction:", result)
    print("Legitimate probability:", round(probability[0] * 100, 2), "%")
    print("Phishing probability:", round(probability[1] * 100, 2), "%")

