import pandas as pd

df = pd.read_csv("output-of-full-dataset-pcap.csv")

print(f"Before: {df['label'].value_counts()}")

benign   = df[df['label'] == 'Benign']
phishing = df[df['label'] == 'Phishing']

phishing_sampled = phishing.sample(n=16934, random_state=42)

df_balanced = pd.concat([benign, phishing_sampled]).sample(
    frac=1, random_state=42
).reset_index(drop=True)

print(f"\nAfter: {df_balanced['label'].value_counts()}")
print(f"Total: {len(df_balanced)}")
print(f"\nBenign:   {len(benign)} ({len(benign)/len(df_balanced)*100:.1f}%)")
print(f"Phishing: {len(phishing_sampled)} "
      f"({len(phishing_sampled)/len(df_balanced)*100:.1f}%)")

df_balanced.to_csv("dataset_balanced.csv", index=False)
print("\nSaved to dataset_balanced.csv")