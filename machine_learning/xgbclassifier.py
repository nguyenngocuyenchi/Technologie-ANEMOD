import pandas as pd
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier
from sklearn.preprocessing import LabelEncoder
import pickle
import ast
from sklearn.metrics import accuracy_score
import numpy as np

df = pd.read_csv("../BCCC-CIC-Bell-DNS-2024/output-of-full-dataset-pcap.csv")


def fix_list_feature(x):
    if isinstance(x, str) and x.startswith("[") and x.endswith("]"):
        try:
            return len(ast.literal_eval(x))
        except:
            return 0
    return x

def fix_dict_feature(x):
    if isinstance(x, str) and x.startswith("{") and x.endswith("}"):
        try:
            d = ast.literal_eval(x)
            if isinstance(d, dict):
                return sum(d.values())
        except:
            return 0
    return x

list_like_features = [
    "uni_gram_domain_name",
    "bi_gram_domain_name",
    "tri_gram_domain_name",
]

for col in list_like_features:
    df[col] = df[col].apply(fix_list_feature)

df["character_distribution"] = df["character_distribution"].apply(fix_dict_feature)



features = [
    "dns_domain_name_length",
    "dns_subdomain_name_length",
    "uni_gram_domain_name",
    "bi_gram_domain_name",
    "tri_gram_domain_name",
    "numerical_percentage",
    "character_distribution",
    "character_entropy",
    "max_continuous_numeric_len",
    "max_continuous_alphabet_len",
    "max_continuous_consonants_len",
    "max_continuous_same_alphabet_len",
    "vowels_consonant_ratio",
    "conv_freq_vowels_consonants",
    "ttl_values_min",
    "ttl_values_max",
    "ttl_values_mean",
    "ttl_values_variance",
    "distinct_A_records",
    "distinct_NS_records",
]


df.drop('Unnamed: 0', axis=1, inplace=True)
df = df.dropna(subset=features + ["label"])

X = df[features]
y = df["label"]

encoder = LabelEncoder()
y = encoder.fit_transform(y)
#print(list(zip(encoder.classes_, encoder.transform(encoder.classes_))))

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

for depth in range(1, 10):
    xgb_depth = XGBClassifier(n_estimators=200, max_depth=depth, random_state=42)
    xgb_depth.fit(X_train, y_train)
    y_pred_xgb_depth = xgb_depth.predict(X_test)
    f1_xgb_depth = accuracy_score(y_test, y_pred_xgb_depth)
    print(f"XGBoost max_depth={depth}: {f1_xgb_depth}")



xgbclassifier = XGBClassifier(n_estimators=200, random_state=42)
xgbclassifier.fit(X_train, y_train)
print("Accuracy Score:", xgbclassifier.score(X_test, y_test))



with open("../model/dns_model_xgbclassifier.pkl", "wb") as f:
    pickle.dump(xgbclassifier, f)

with open("../model/label_encoder_xgbclassifier.pkl", "wb") as f:
    pickle.dump(encoder, f)

print(xgbclassifier.feature_importances_)


print("Model saved")




"""
XGBoost max_depth=1: 0.8994368463395012
XGBoost max_depth=2: 0.9396621078037007
XGBoost max_depth=3: 0.9597747385358005
XGBoost max_depth=4: 0.9654062751407884
XGBoost max_depth=5: 0.9710378117457763
XGBoost max_depth=6: 0.9670152855993563
XGBoost max_depth=7: 0.9710378117457763
XGBoost max_depth=8: 0.9662107803700724
XGBoost max_depth=9: 0.9702333065164923

Accuracy Score: 0.9670152855993563

[0.32358384 0.04470584 0.         0.         0.         0.0495983
 0.         0.0214236  0.         0.03273252 0.04872414 0.18030532
 0.02511852 0.02146615 0.0697094  0.02621659 0.03735422 0.08520224
 0.03385933 0.        ]
"""