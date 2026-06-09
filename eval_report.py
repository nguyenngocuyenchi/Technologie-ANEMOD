import pandas as pd
import re
from sklearn.metrics import classification_report, cohen_kappa_score
from itertools import combinations

CSV_FILE   = "eval_results.csv"
ALL_LABELS = ["Benign", "Suspicious", "Dangerous"]

llm_cols = [
    ("Gemini", "gemini_verdict"),
    ("OpenAI", "openai_verdict"),
    ("Claude", "claude_verdict"),
]

df = pd.read_csv(CSV_FILE)
print(f"Loaded {len(df)} domains from {CSV_FILE}")

for llm, col in llm_cols:
    valid = df[~df[col].isin(["Unknown", "N/A"])].copy()
    if len(valid) == 0:
        print(f"\n{llm}: no valid verdicts")
        continue
    print(f"\n{'='*60}")
    print(f"{llm.upper()} vs GROUND TRUTH  ({len(valid)}/{len(df)} parseable)")
    print("="*60)
    print(classification_report(
        valid["ground_truth"].tolist(),
        valid[col].tolist(),
        labels=ALL_LABELS,
        zero_division=0
    ))
    try:
        kappa = cohen_kappa_score(
            valid["ground_truth"].tolist(),
            valid[col].tolist()
        )
        print(f"Cohen's kappa ({llm} vs GT): {kappa:.3f}")
    except Exception:
        print(f"Cohen's kappa ({llm} vs GT): could not compute")

print(f"\n{'='*60}")
print("INTER-MODEL AGREEMENT (Cohen's kappa)")
print("="*60)
for (n1, c1), (n2, c2) in combinations(llm_cols, 2):
    valid = df[
        ~df[c1].isin(["Unknown", "N/A"]) &
        ~df[c2].isin(["Unknown", "N/A"])
    ].copy()
    if len(valid) < 2:
        print(f"  {n1} vs {n2}: not enough data")
        continue
    try:
        k = cohen_kappa_score(valid[c1].tolist(), valid[c2].tolist())
        print(f"  {n1} vs {n2}: kappa = {k:.3f}  (n={len(valid)})")
    except Exception:
        print(f"  {n1} vs {n2}: could not compute")

print(f"\nDISAGREEMENT CASES:")
verdict_cols = [c for _, c in llm_cols]
disagreements = 0
for _, row in df.iterrows():
    verdicts = [row[c] for c in verdict_cols if row[c] not in ("N/A", "Unknown")]
    if len(set(verdicts)) > 1:
        parts = " | ".join(f"{n}={row[c]}" for n, c in llm_cols)
        print(f"  {row['domain']}: {parts} | GT={row['ground_truth']}")
        disagreements += 1
if disagreements == 0:
    print("  None — all models agreed on every domain")

print(f"\n{'='*60}")
print("ACCURACY SUMMARY")
print("="*60)
for llm, col in llm_cols:
    corr_col = f"{llm.lower()}_correct"
    valid    = df[~df[col].isin(["N/A", "Unknown"])]
    unknown  = df[col].isin(["Unknown"]).sum()
    if len(valid) == 0:
        print(f"  {llm}: no valid verdicts")
        continue
    acc = (valid[corr_col] == True).sum()
    print(f"  {llm}: {acc}/{len(df)} correct | "
          f"{len(valid)}/{len(df)} parseable | "
          f"{unknown} Unknown")

print(f"\nPER-CLASS ACCURACY")
print("="*60)
for cls in ALL_LABELS:
    subset = df[df["ground_truth"] == cls]
    if len(subset) == 0:
        continue
    row_parts = [f"{cls} (n={len(subset)})"]
    for llm, col in llm_cols:
        valid = subset[~subset[col].isin(["Unknown", "N/A"])]
        if len(valid) == 0:
            row_parts.append(f"{llm}=N/A")
        else:
            acc = (valid[col] == cls).sum()
            row_parts.append(f"{llm}={acc}/{len(subset)}")
    print("  " + " | ".join(row_parts))

print(f"\nPER-BRAND BREAKDOWN (OpenAI accuracy)")
print("="*60)
print(df.groupby("brand")["openai_correct"].agg(["sum","count","mean"]).round(2))