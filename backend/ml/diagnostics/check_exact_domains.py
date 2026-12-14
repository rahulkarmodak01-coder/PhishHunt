import pandas as pd
from urllib.parse import urlparse

df = pd.read_csv("dataset/urls_large.csv")

domains = [
    "google.com",
    "github.com",
    "apple.com",
    "example.com",
    "microsoft.com",
    "wikipedia.org",
    "python.org",
    "mozilla.org",
]

def get_hostname(url):
    try:
        parsed = urlparse(
            url if "://" in url else "https://" + url
        )
        return (parsed.hostname or "").lower().rstrip(".")
    except Exception:
        return ""

df["hostname"] = df["url"].astype(str).apply(get_hostname)

print("\nEXACT DOMAIN ANALYSIS")
print("=" * 65)

for domain in domains:
    matches = df[
        (df["hostname"] == domain) |
        (df["hostname"].str.endswith("." + domain))
    ]

    print(f"\nDomain: {domain}")
    print("Total exact/subdomain matches:", len(matches))

    if not matches.empty:
        print("Label distribution:")
        print(matches["label"].value_counts().sort_index().to_dict())

        print("Examples:")
        print(matches[["url", "label"]].head(5).to_string(index=False))