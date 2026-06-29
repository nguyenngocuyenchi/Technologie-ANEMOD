import pandas as pd
import numpy as np
from sklearn.metrics import confusion_matrix

ALL_LABELS = ["Benign", "Suspicious", "Dangerous"]

for model, col in [("Gemini","gemini_verdict"),
                   ("OpenAI","openai_verdict"),
                   ("Claude","claude_verdict")]:
    all_gt, all_pr = [], []
    for run in range(1, 6):
        df = pd.read_csv(f"eval_results_run{run}.csv")
        valid = df[~df[col].isin(["N/A","Unknown"])]
        all_gt.extend(valid["ground_truth"].tolist())
        all_pr.extend(valid[col].tolist())
    
    cm = confusion_matrix(all_gt, all_pr, labels=ALL_LABELS)
    print(f"\n{model} (aggregated over 5 runs):")
    print(f"{'':12} {'Pred Ben':>10} {'Pred Sus':>10} {'Pred Dan':>10}")
    for i, label in enumerate(ALL_LABELS):
        print(f"{label:<12} {cm[i,0]:>10} {cm[i,1]:>10} {cm[i,2]:>10}")

"""Gemini (aggregated over 5 runs):
               Pred Ben   Pred Sus   Pred Dan
Benign              250          0          0
Suspicious           49         66        135
Dangerous             7         15        228

OpenAI (aggregated over 5 runs):
               Pred Ben   Pred Sus   Pred Dan
Benign              234         11          5
Suspicious           49        108         93
Dangerous            16          4        230

Claude (aggregated over 5 runs):
               Pred Ben   Pred Sus   Pred Dan
Benign              250          0          0
Suspicious          107         12        131
Dangerous            30          5        215
"""