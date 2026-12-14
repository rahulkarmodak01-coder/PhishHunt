import pandas as pd

from backend.ml.predict import extract_features, FEATURE_NAMES

urls = [
    "https://www.google.com",
    "https://github.com",
    "https://www.apple.com",
    "https://example.com",
    "https://www.microsoft.com",
    "https://www.wikipedia.org",
    "https://www.python.org",
    "https://www.mozilla.org",
]

features = pd.DataFrame(
    [extract_features(url) for url in urls],
    columns=FEATURE_NAMES
)

columns_to_check = [
    "url_length",
    "hostname_length",
    "path_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "subdomain_count",
    "digit_ratio",
    "letter_ratio",
    "special_ratio",
    "url_entropy",
    "suspicious_word_count",
    "brand_count",
    "suspicious_tld",
    "path_depth",
    "hostname_has_digit",
    "hostname_has_hyphen",
]

features.insert(0, "URL", urls)

print("\nCOMPARISON OF URL FEATURES")
print("=" * 100)

print(features[["URL"] + columns_to_check].to_string(index=False))