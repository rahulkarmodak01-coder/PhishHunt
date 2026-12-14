import pandas as pd

df = pd.read_csv("dataset/urls_large.csv")

print("=" * 60)
print("PHISHHUNT DATASET DUPLICATE ANALYSIS")
print("=" * 60)

print("\nTotal records:", len(df))

# Exact duplicate URLs
duplicate_urls = df["url"].duplicated().sum()

print("\nExact duplicate URL records:", duplicate_urls)

# Unique URLs
print("Unique URLs:", df["url"].nunique())

# URLs appearing with conflicting labels
label_counts = df.groupby("url")["label"].nunique()

conflicting_urls = label_counts[label_counts > 1]

print("\nURLs with conflicting labels:", len(conflicting_urls))

if len(conflicting_urls) > 0:
    print("\nExamples of conflicting URLs:")

    examples = conflicting_urls.index[:10]

    print(
        df[df["url"].isin(examples)]
        .sort_values("url")
        [["url", "label"]]
        .to_string(index=False)
    )

# Duplicate records
print("\nDuplicate record percentage:")

print(
    round(
        duplicate_urls / len(df) * 100,
        2
    ),
    "%"
)