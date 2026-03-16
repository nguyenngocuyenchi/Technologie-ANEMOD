import pandas as pd
from sklearn.model_selection import train_test_split
from xgboost import XGBRegressor
from sklearn.preprocessing import LabelEncoder
import pickle
import ast
from sklearn.metrics import accuracy_score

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
    xgb_depth = XGBRegressor(objective ='reg:squarederror', 
                            colsample_bytree=1,
                            learning_rate=0.3, 
                            max_depth=depth, 
                            n_estimators=100,
                            subsample=1)
    xgb_depth.fit(X_train, y_train)
    y_pred_xgb_depth = xgb_depth.predict(X_test)
    binary_pred = [1 if prob > 0.5 else 0 for prob in y_pred_xgb_depth]
    f1_xgb_depth = accuracy_score(y_test, binary_pred)
    print(f"XGBoost max_depth={depth}: {f1_xgb_depth}")



xgbregressor = XGBRegressor(objective ='reg:squarederror', 
                            colsample_bytree=1,
                            learning_rate=0.3, 
                            max_depth=10, 
                            n_estimators=100,
                            subsample=1)
xgbregressor.fit(X_train, y_train)
print("Accuracy Score:", xgbregressor.score(X_test, y_test))



with open("../model/dns_model_xgbregressor.pkl", "wb") as f:
    pickle.dump(xgbregressor, f)

with open("../model/label_encoder_xgbregressor.pkl", "wb") as f:
    pickle.dump(encoder, f)

print("Model saved")

"""
XGBoost max_depth=1: 0.8889782783588094
XGBoost max_depth=2: 0.913917940466613
XGBoost max_depth=3: 0.9420756234915527
XGBoost max_depth=4: 0.9597747385358005
XGBoost max_depth=5: 0.9678197908286403
XGBoost max_depth=6: 0.9646017699115044
XGBoost max_depth=7: 0.9662107803700724
XGBoost max_depth=8: 0.9694288012872083
XGBoost max_depth=9: 0.9726468222043443

Accuracy Score: 0.8474315404891968

"""