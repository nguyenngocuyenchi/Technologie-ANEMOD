import pandas as pd 
from urllib.parse import urlparse
from tld import get_tld
import re

from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from xgboost import XGBClassifier
from xgboost import XGBRegressor
from lightgbm import LGBMClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import MinMaxScaler, StandardScaler
from sklearn.metrics import f1_score, accuracy_score
from sklearn.neural_network import MLPClassifier


df = pd.read_csv("../BCCC-CIC-Bell-DNS-2024/output-of-full-dataset-pcap.csv")

df['url'] = df['url'].apply(lambda x: str(x).replace('[.]', '.'))
df.drop('Unnamed: 0', axis=1, inplace=True)

#url length
def url_length(url):
    return len(str(url))
df['url_length'] = df['url'].apply(url_length)


#netloc length
def hostname_length(url):
    try:
        parsed = urlparse(str(url))
        return len(parsed.netloc)
    except:
        return 0
df['hostname_length'] = df['url'].apply(hostname_length)


#path length
def path_length(url):
    try:
        parsed = urlparse(str(url))
        return len(parsed.path)
    except:
        return 0
df['path_length'] = df['url'].apply(path_length)


#first directory length
def fd_length(url):
    try:
        urlpath = urlparse(str(url)).path   
        return len(urlpath.split('/')[1])
    except:
        return 0
df['fd_length'] = df['url'].apply(fd_length)


#top level domain length
df['tld'] = df['url'].apply(lambda i: get_tld(i, fail_silently=True))
def tld_length(tld):
    try:
        return len(tld)
    except:
        return -1 
df['tld_length'] = df['tld'].apply(tld_length)

df = df.drop(columns=["tld"])

#count features
def count_hyphen(url):
    return str(url).count('-')
df['count-'] = df['url'].apply(count_hyphen)

def count_atrate(url):
    return str(url).count('@')
df['count@'] = df['url'].apply(count_atrate)

def count_ques(url):
    return str(url).count('?')
df['count?'] = df['url'].apply(count_ques)

def count_perc(url):
    return str(url).count('%')
df['count%'] = df['url'].apply(count_perc)

def count_dot(url):
    return str(url).count('.')
df['count.'] = df['url'].apply(count_dot)

def count_equal(url):
    return str(url).count('=')
df['count='] = df['url'].apply(count_equal)

def count_http(url):
    return str(url).count('http')
df['count-http'] = df['url'].apply(count_http)

def count_https(url):
    return str(url).count('https')
df['count-https'] = df['url'].apply(count_https)

def count_www(url):
    return str(url).count('www')
df['count-www'] = df['url'].apply(count_www)

def digit_count(url):
    digits = 0
    for i in url:
        if i.isnumeric():
            digits = digits + 1
    return digits
df['count-digits']= df['url'].apply(digit_count)

def letter_count(url):
    letters = 0
    for i in url:
        if i.isalpha():
            letters = letters + 1
    return letters
df['count-letters']= df['url'].apply(letter_count)


def no_of_dir(url):
    try:
        return urlparse(str(url)).path.count('/')
    except:
        return 0
df['count_dir'] = df['url'].apply(no_of_dir)


def having_ip_address(url):
    match = re.search(
        '(([01]?\\d\\d?|2[0-4]\\d|25[0-5])\\.([01]?\\d\\d?|2[0-4]\\d|25[0-5])\\.([01]?\\d\\d?|2[0-4]\\d|25[0-5])\\.'
        '([01]?\\d\\d?|2[0-4]\\d|25[0-5])\\/)|'  
        '((0x[0-9a-fA-F]{1,2})\\.(0x[0-9a-fA-F]{1,2})\\.(0x[0-9a-fA-F]{1,2})\\.(0x[0-9a-fA-F]{1,2})\\/)' 
        '(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}', url
    )
    if match:
        return -1
    else:
        return 1

df['use_of_ip'] = df['url'].apply(having_ip_address) 

def shortening_service(url):
    match = re.search(
        r'bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|'
        r'yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|'
        r'short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|'
        r'doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|'
        r'db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|'
        r'q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|'
        r'x\.co|prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|'
        r'tr\.im|link\.zip\.net',
        url
    )
    if match:
        return -1
    else:
        return 1
df['short_url'] = df['url'].apply(shortening_service)


print(df.head())


df.to_csv("dataset/preprocessed_dataset1.csv")
df = pd.read_csv("dataset/preprocessed_dataset1.csv")


X = df[['url_length', 'hostname_length', 
       'path_length', 'fd_length', 'tld_length', 'count-', 'count@', 'count?',
       'count%', 'count.', 'count=', 'count-http','count-https', 'count-www', 'count-digits',
       'count-letters', 'count_dir', 'use_of_ip', 'short_url']] 

y = df['result']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)

# Régression Logistic

lr = LogisticRegression(max_iter=1000)
lr.fit(X_train, y_train)
y_pred_lr = lr.predict(X_test)
f1_lr = f1_score(y_test, y_pred_lr)
print("Régression Logistique F1 Score:", f1_lr)
accuracy_lr = accuracy_score(y_test, y_pred_lr)
print("Régression Logistique Accuracy Score:", accuracy_lr)


# XGboost Classifier
for depth in range(1, 10):
    xgb_depth = XGBClassifier(n_estimators=200, max_depth=depth, random_state=42)
    xgb_depth.fit(X_train, y_train)
    y_pred_xgb_depth = xgb_depth.predict(X_test)
    f1_xgb_depth = f1_score(y_test, y_pred_xgb_depth)
    print(f"XGboost, max_depth={depth}: {f1_xgb_depth}")

xgb = XGBClassifier(max_depth=6)
xgb.fit(X_train, y_train)
y_pred_xgb = xgb.predict(X_test)
f1_xgb = f1_score(y_test, y_pred_xgb)
print(f"XGboost F1 Score: {f1_xgb}")
accuracy_xgb = accuracy_score(y_test, y_pred_xgb)
print(f"XGboost Accuracy Score: {accuracy_xgb}")


#XGboost Regressor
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
