import pandas as pd
from urllib.parse import urlparse

DATASET_PATH = "dataset/urls_large.csv"

df = pd.read_csv(DATASET_PATH)

print("\nDATASET OVERVIEW")
print("=" * 60)

print("Total URLs:", len(df))
print("\nLabel distribution:")
print(df["label"].value_counts().sort_index())

print("\nSample legitimate URLs (label 0):")
for url in df[df["label"] == 0]["url"].head(15):
    print(url)

print("\nSample phishing URLs (label 1):")
for url in df[df["label"] == 1]["url"].head(15):
    print(url)

print("\nKNOWN DOMAIN CHECK")
print("=" * 60)

known_domains = [
    "google.com",
    "github.com",
    "apple.com",
    "example.com",
    "microsoft.com",
    "wikipedia.org",
    "python.org",
    "mozilla.org",
]

for domain in known_domains:
    matches = df[df["url"].astype(str).str.contains(
        domain, case=False, regex=False
    )]

    print(f"\n{domain}: {len(matches)} matches")

    if not matches.empty:
        print(matches[["url", "label"]].head(3).to_string(index=False))