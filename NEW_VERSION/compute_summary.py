import pandas as pd
import numpy as np
from sklearn.metrics import cohen_kappa_score

all_stats = {"Gemini": {"acc": [], "kappa": []},
             "OpenAI": {"acc": [], "kappa": []},
             "Claude": {"acc": [], "kappa": []}}

for run in range(1, 6):
    df = pd.read_csv(f"eval_results_run{run}.csv")
    
    for model, col in [("Gemini", "gemini_verdict"),
                       ("OpenAI", "openai_verdict"),
                       ("Claude", "claude_verdict")]:
        valid = df[~df[col].isin(["N/A", "Unknown"])].copy()
        if len(valid) == 0:
            continue
        acc = (valid[col] == valid["ground_truth"]).sum() / len(df)
        try:
            kap = cohen_kappa_score(valid["ground_truth"], valid[col])
        except Exception:
            kap = float("nan")
        all_stats[model]["acc"].append(acc)
        all_stats[model]["kappa"].append(kap)

print(f"\n{'Model':<15} {'Acc mean':>10} {'Acc std':>10} {'Kappa mean':>12} {'Kappa std':>10}")
print("-" * 60)
for model in ["Gemini", "OpenAI", "Claude"]:
    accs   = all_stats[model]["acc"]
    kappas = all_stats[model]["kappa"]
    print(f"\n{model}:")
    print(f"  acc per run:   {all_stats[model]['acc']}")
    print(f"  kappa per run: {all_stats[model]['kappa']}")
    if not accs:
        continue
    print(f"{model:<15} {np.mean(accs):>10.3f} {np.std(accs):>10.3f} "
          f"{np.mean(kappas):>12.3f} {np.std(kappas):>10.3f}")

pd.DataFrame([{
    "model": m,
    "acc_mean":   round(np.mean(all_stats[m]["acc"]), 4),
    "acc_std":    round(np.std(all_stats[m]["acc"]), 4),
    "kappa_mean": round(np.mean(all_stats[m]["kappa"]), 4),
    "kappa_std":  round(np.std(all_stats[m]["kappa"]), 4),
} for m in ["Gemini", "OpenAI", "Claude"] if all_stats[m]["acc"]
]).to_csv("eval_summary.csv", index=False)

print("\nSaved to eval_summary.csv")



"""
Model             Acc mean    Acc std   Kappa mean  Kappa std
------------------------------------------------------------

Gemini:
  acc per run:   [np.float64(0.7266666666666667), np.float64(0.72), np.float64(0.72), np.float64(0.7333333333333333), np.float64(0.7266666666666667)]
  kappa per run: [0.5900000000000001, 0.5800000000000001, 0.5800000000000001, 0.6, 0.5900000000000001]
Gemini               0.725      0.005        0.588      0.007

OpenAI:
  acc per run:   [np.float64(0.76), np.float64(0.7533333333333333), np.float64(0.7533333333333333), np.float64(0.78), np.float64(0.7666666666666667)]
  kappa per run: [0.64, 0.63, 0.6300000000000001, 0.6699999999999999, 0.65]
OpenAI               0.763      0.010        0.644      0.015

Claude:
  acc per run:   [np.float64(0.64), np.float64(0.6333333333333333), np.float64(0.64), np.float64(0.6333333333333333), np.float64(0.6333333333333333)]
  kappa per run: [0.4600000000000001, 0.44999999999999996, 0.4600000000000001, 0.44999999999999996, 0.44999999999999996]
Claude               0.636      0.003        0.454      0.005
"""