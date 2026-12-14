import pandas as pd
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split

df = pd.read_csv("dataset/urls_large.csv")

def get_domain(url):
    try:
        parsed = urlparse(
            url if "://" in url else "http://" + url
        )
        return (parsed.hostname or "").lower()
    except Exception:
        return ""

df["domain"] = df["url"].astype(str).apply(get_domain)

train_df, test_df = train_test_split(
    df,
    test_size=0.20,
    random_state=42,
    stratify=df["label"]
)

train_domains = set(train_df["domain"])
test_domains = set(test_df["domain"])

overlap = train_domains.intersection(test_domains)

print("=" * 60)
print("DOMAIN OVERLAP ANALYSIS")
print("=" * 60)

print("\nTraining URLs:", len(train_df))
print("Testing URLs:", len(test_df))

print("\nUnique training domains:", len(train_domains))
print("Unique testing domains:", len(test_domains))

print("\nDomains appearing in BOTH sets:", len(overlap))

if overlap:
    print("\nSample overlapping domains:")
    for domain in list(sorted(overlap))[:20]:
        print(domain)

print("\nPercentage of test domains also in training:")
print(
    round(len(overlap) / len(test_domains) * 100, 2),
    "%"
)