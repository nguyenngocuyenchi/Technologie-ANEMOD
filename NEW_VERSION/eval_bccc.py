import joblib
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, classification_report
from feature_engineering import extract_features_from_domain

df = pd.read_csv("eval_results.csv")
model = joblib.load("model/dns_model_xgbclassifier.pkl")

results = []
for _, row in df.iterrows():
    try:
        features = extract_features_from_domain(row["domain"])
        used = list(model.feature_names_in_)
        missing = [f for f in used if f not in features]
        if missing:
            results.append(-1)
            continue
        feat_df = pd.DataFrame([[features[f] for f in used]], columns=used)
        pred = int(model.predict(feat_df)[0])
        results.append(pred)
    except Exception:
        results.append(-1)

df["xgb_pred"] = results
valid = df[df["xgb_pred"] != -1].copy()

for sus_label, sus_name in [(0, "Sus→Benign"), (1, "Sus→Phishing")]:
    valid["gt_binary"] = valid["ground_truth"].map({
        "Benign": 0,
        "Suspicious": sus_label,
        "Dangerous": 1
    })

    print(f"Mapping: {sus_name}")
    print(classification_report(
        valid["gt_binary"], valid["xgb_pred"],
        target_names=["Benign/Sus", "Phishing"]
    ))
    print(f"Accuracy: {accuracy_score(valid['gt_binary'], valid['xgb_pred']):.3f}") 

    print(f"wF1: {f1_score(valid['gt_binary'], valid['xgb_pred'], average='weighted'):.3f}")
    
    print(f"Phish-F1: {f1_score(valid['gt_binary'], valid['xgb_pred'], pos_label=1):.3f}")


"""
Mapping: Sus→Benign
              precision    recall  f1-score   support

  Benign/Sus       0.74      1.00      0.85       100
    Phishing       1.00      0.28      0.44        50

    accuracy                           0.76       150
   macro avg       0.87      0.64      0.64       150
weighted avg       0.82      0.76      0.71       150

Accuracy: 0.760
wF1: 0.711
Phish-F1: 0.438


Mapping: Sus→Phishing
              precision    recall  f1-score   support

  Benign/Sus       0.37      1.00      0.54        50
    Phishing       1.00      0.14      0.25       100

    accuracy                           0.43       150
   macro avg       0.68      0.57      0.39       150
weighted avg       0.79      0.43      0.34       150

Accuracy: 0.427
wF1: 0.343
Phish-F1: 0.246
"""