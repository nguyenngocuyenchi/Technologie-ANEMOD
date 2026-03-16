import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import MinMaxScaler, StandardScaler
from sklearn.preprocessing import LabelEncoder
import pickle
import ast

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

lr = LogisticRegression(max_iter=100000)
lr.fit(X_train, y_train)
print("Accuracy Score:", lr.score(X_test, y_test))

lr_norm = make_pipeline(MinMaxScaler(), LogisticRegression(max_iter=100000))
lr_norm.fit(X_train, y_train)
print("Accuracy MinMax Score:", lr_norm.score(X_test, y_test))

lr_std = make_pipeline(StandardScaler(), LogisticRegression(max_iter=100000))
lr_std.fit(X_train, y_train)
print("Accuracy Standard Score:", lr_std.score(X_test, y_test))



with open("../model/dns_model_lr.pkl", "wb") as f:
    pickle.dump(lr, f)

with open("../model/label_encoder_lr.pkl", "wb") as f:
    pickle.dump(encoder, f)

print("Model saved")

#Accuracy Score: 0.835076427996782
#Accuracy MinMax Score: 0.8744971842316975
#Accuracy Standard Score: 0.8817377312952535

#kaggle ratio DB-CIC
#Accuracy Score: 0.8560606060606061


