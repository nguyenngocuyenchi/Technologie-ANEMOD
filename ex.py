import pandas as pd

df = pd.read_csv("eval_results.csv")
print(df.columns.tolist())

correct = (df["gemini_verdict"] == df["ground_truth"]).sum()
total = len(df)
print(f"Gemini correct: {correct}/{total} = {correct/total:.3f}")
print(f"Unknown count: {(df['gemini_verdict'] == 'Unknown').sum()}")