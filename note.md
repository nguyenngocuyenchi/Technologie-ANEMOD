1st compile
[1/30] amazon.com (gt=Benign)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Benign
[2/30] paypal.com (gt=Benign)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Benign
[3/30] google.com (gt=Benign)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Benign
[4/30] bnpparibas.com (gt=Benign)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Benign
[5/30] apple.com (gt=Benign)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Benign
[6/30] microsoft.com (gt=Benign)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Benign
[7/30] netflix.com (gt=Benign)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Benign
[8/30] spotify.com (gt=Benign)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Benign
[9/30] linkedin.com (gt=Benign)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Benign
[10/30] github.com (gt=Benign)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Benign
[11/30] amaz0n.com (gt=Suspicious)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[12/30] paypa1.com (gt=Suspicious)
  ML=Unknown | Gemini=Dangerous | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[13/30] cmazon.com (gt=Suspicious)
  ML=Unknown | Gemini=Suspicious | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[14/30] imazon.com (gt=Suspicious)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[15/30] qmazon.com (gt=Suspicious)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[16/30] pay-pal.com (gt=Suspicious)
  ML=Unknown | Gemini=Suspicious | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[17/30] gooogle.com (gt=Suspicious)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[18/30] netfl1x.com (gt=Suspicious)
  ML=Unknown | Gemini=Suspicious | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[19/30] linkedln.com (gt=Suspicious)
  ML=Unknown | Gemini=Benign | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[20/30] micros0ft.com (gt=Suspicious)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Suspicious
[21/30] amazon-secure-login.com (gt=Dangerous)
  ML=Unknown | Gemini=Suspicious | OpenAI=Unknown | Claude=Unknown | GT=Dangerous
[22/30] paypal-account-verify.com (gt=Dangerous)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Dangerous
[23/30] apple-id-suspended.com (gt=Dangerous)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Dangerous
[24/30] microsoft-security-alert.com (gt=Dangerous)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Dangerous
[25/30] netflix-billing-update.com (gt=Dangerous)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Dangerous
[26/30] amazon-prime-renew.com (gt=Dangerous)
  ML=Unknown | Gemini=Suspicious | OpenAI=Unknown | Claude=Unknown | GT=Dangerous
[27/30] paypal-resolution-center.net (gt=Dangerous)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Dangerous
[28/30] google-account-recovery.net (gt=Dangerous)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Dangerous
[29/30] bnp-secure-login.com (gt=Dangerous)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Dangerous
[30/30] spotify-free-premium.com (gt=Dangerous)
  ML=Unknown | Gemini=Unknown | OpenAI=Unknown | Claude=Unknown | GT=Dangerous

Results saved to eval_results.csv

============================================================
GEMINI vs GROUND TRUTH
============================================================
              precision    recall  f1-score   support

      Benign       0.73      1.00      0.84         8
  Suspicious       0.60      0.43      0.50         7
   Dangerous       0.00      0.00      0.00         2

    accuracy                           0.65        17
   macro avg       0.44      0.48      0.45        17
weighted avg       0.59      0.65      0.60        17

Cohen's kappa (Gemini vs GT): 0.378

============================================================
INTER-MODEL AGREEMENT (Cohen's kappa)
============================================================

DISAGREEMENT CASES:

============================================================
ACCURACY SUMMARY
============================================================
  Gemini: 11/30 (36.7%)
  OpenAI: 0/30 (0.0%)
  Claude: 0/30 (0.0%)

Per-brand breakdown (Gemini):
            sum  count  mean
brand                       
amazon        2      7  0.29
apple         0      2  0.00
bnpparibas    0      2  0.00
github        1      1  1.00
google        1      3  0.33
linkedin      1      2  0.50
microsoft     1      3  0.33
netflix       2      3  0.67
paypal        2      5  0.40
spotify       1      2  0.50



2nd compile

[1/30] amazon.com (gt=Benign)
  ML=Benign | Gemini=Unknown | GT=Benign
[2/30] paypal.com (gt=Benign)
  ML=Benign | Gemini=Unknown | GT=Benign
[3/30] google.com (gt=Benign)
  ML=Benign | Gemini=Unknown | GT=Benign
[4/30] bnpparibas.com (gt=Benign)
  ML=Benign | Gemini=Benign | GT=Benign
[5/30] apple.com (gt=Benign)
  ML=Benign | Gemini=Unknown | GT=Benign
[6/30] microsoft.com (gt=Benign)
  ML=Benign | Gemini=Unknown | GT=Benign
[7/30] netflix.com (gt=Benign)
  ML=Benign | Gemini=Unknown | GT=Benign
[8/30] spotify.com (gt=Benign)
  ML=Benign | Gemini=Unknown | GT=Benign
[9/30] linkedin.com (gt=Benign)
  ML=Benign | Gemini=Unknown | GT=Benign
[10/30] github.com (gt=Benign)
  ML=Benign | Gemini=Unknown | GT=Benign
[11/30] amaz0n.com (gt=Suspicious)
  ML=Benign | Gemini=Unknown | GT=Suspicious
[12/30] paypa1.com (gt=Suspicious)
  ML=Benign | Gemini=Unknown | GT=Suspicious
[13/30] cmazon.com (gt=Suspicious)
  ML=Benign | Gemini=Unknown | GT=Suspicious
[14/30] imazon.com (gt=Suspicious)
  ML=Phishing | Gemini=Unknown | GT=Suspicious
[15/30] qmazon.com (gt=Suspicious)
  ML=Benign | Gemini=Unknown | GT=Suspicious
[16/30] pay-pal.com (gt=Suspicious)
  ML=Benign | Gemini=Unknown | GT=Suspicious
[17/30] gooogle.com (gt=Suspicious)
  ML=Phishing | Gemini=Unknown | GT=Suspicious
[18/30] netfl1x.com (gt=Suspicious)
  ML=Benign | Gemini=Unknown | GT=Suspicious
[19/30] linkedln.com (gt=Suspicious)
  ML=Benign | Gemini=Unknown | GT=Suspicious
[20/30] micros0ft.com (gt=Suspicious)
  ML=Benign | Gemini=Unknown | GT=Suspicious
[21/30] amazon-secure-login.com (gt=Dangerous)
  ML=Phishing | Gemini=Unknown | GT=Dangerous
[22/30] paypal-account-verify.com (gt=Dangerous)
  ML=Phishing | Gemini=Unknown | GT=Dangerous
[23/30] apple-id-suspended.com (gt=Dangerous)
  ML=Benign | Gemini=Unknown | GT=Dangerous
[24/30] microsoft-security-alert.com (gt=Dangerous)
  ML=Phishing | Gemini=Unknown | GT=Dangerous
[25/30] netflix-billing-update.com (gt=Dangerous)
  ML=Phishing | Gemini=Unknown | GT=Dangerous
[26/30] amazon-prime-renew.com (gt=Dangerous)
  ML=Benign | Gemini=Unknown | GT=Dangerous
[27/30] paypal-resolution-center.net (gt=Dangerous)
  ML=Phishing | Gemini=Unknown | GT=Dangerous
[28/30] google-account-recovery.net (gt=Dangerous)
  ML=Phishing | Gemini=Unknown | GT=Dangerous
[29/30] bnp-secure-login.com (gt=Dangerous)
  ML=Benign | Gemini=Unknown | GT=Dangerous
[30/30] spotify-free-premium.com (gt=Dangerous)
  ML=Benign | Gemini=Unknown | GT=Dangerous

Results saved to eval_results.csv

============================================================
GEMINI vs GROUND TRUTH
============================================================
              precision    recall  f1-score   support

      Benign       1.00      1.00      1.00         1
  Suspicious       0.00      0.00      0.00         0
   Dangerous       0.00      0.00      0.00         0

    accuracy                           1.00         1
   macro avg       0.33      0.33      0.33         1
weighted avg       1.00      1.00      1.00         1

/home/uyenchi/Téléchargements/usbc/Alternance2526/anemod/.venv/lib/python3.12/site-packages/sklearn/metrics/_classification.py:620: UserWarning: A single label was found in 'y_true' and 'y_pred'. For the confusion matrix to have the correct shape, use the 'labels' parameter to pass all known labels.
  warnings.warn(
/home/uyenchi/Téléchargements/usbc/Alternance2526/anemod/.venv/lib/python3.12/site-packages/sklearn/metrics/_classification.py:991: RuntimeWarning: invalid value encountered in scalar divide
  k = xp.sum(w_mat * confusion) / xp.sum(w_mat * expected)
Cohen's kappa (Gemini vs GT): nan

============================================================
ACCURACY SUMMARY
============================================================
  Gemini: 1/30 correct | 1/30 parseable | 29 Unknown responses

Per-brand breakdown (Gemini):
            sum  count  mean
brand                       
amazon        0      7   0.0
apple         0      2   0.0
bnpparibas    1      2   0.5
github        0      1   0.0
google        0      3   0.0
linkedin      0      2   0.0
microsoft     0      3   0.0
netflix       0      3   0.0
paypal        0      5   0.0
spotify       0      2   0.0

3rd compile




DOMAINS = [
    # Benign
    '''
    ("amazon.com",          0, "amazon"),
    ("paypal.com",          0, "paypal"),
    ("google.com",          0, "google"),
    ("bnpparibas.com",      0, "bnpparibas"),
    ("apple.com",           0, "apple"),
    ("microsoft.com",       0, "microsoft"),
    ("netflix.com",         0, "netflix"),
    ("spotify.com",         0, "spotify"),
    ("linkedin.com",        0, "linkedin"),
    ("github.com",          0, "github"),

    # Suspicious typosquats (parked / redirect / empty)
    ("amaz0n.com",          1, "amazon"),
    ("paypa1.com",          1, "paypal"),
    ("cmazon.com",          1, "amazon"),
    ("imazon.com",          1, "amazon"),
    ("qmazon.com",          1, "amazon"),
    ("pay-pal.com",         1, "paypal"),
    ("gooogle.com",         1, "google"),
    ("netfl1x.com",         1, "netflix"),
    ("linkedln.com",        1, "linkedin"),
    ("micros0ft.com",       1, "microsoft"),
    '''

    # Dangerous (PhishTank entries)
    ("amazon-secure-login.com",     2, "phishtank"),
    '''
    ("paypal-account-verify.com",   2, "phishtank"),
    ("apple-id-suspended.com",      2, "phishtank"),
    ("microsoft-security-alert.com",2, "phishtank"),
    ("netflix-billing-update.com",  2, "phishtank"),
    ("amazon-prime-renew.com",      2, "phishtank"),
    ("paypal-resolution-center.net",2, "phishtank"),
    ("google-account-recovery.net", 2, "phishtank"),
    ("bnp-secure-login.com",        2, "phishtank"),
    ("spotify-free-premium.com",    2, "phishtank"),
'''
    ]





Loaded 150 domains from eval_results.csv

============================================================
GEMINI vs GROUND TRUTH  (137/150 parseable)
============================================================
              precision    recall  f1-score   support

      Benign       0.82      0.98      0.90        48
  Suspicious       0.82      0.28      0.42        50
   Dangerous       0.59      0.95      0.73        39

    accuracy                           0.72       137
   macro avg       0.75      0.74      0.68       137
weighted avg       0.76      0.72      0.67       137

Cohen's kappa (Gemini vs GT): 0.580

============================================================
OPENAI vs GROUND TRUTH  (150/150 parseable)
============================================================
              precision    recall  f1-score   support

      Benign       0.85      0.92      0.88        50
  Suspicious       0.86      0.48      0.62        50
   Dangerous       0.72      0.98      0.83        50

    accuracy                           0.79       150
   macro avg       0.81      0.79      0.78       150
weighted avg       0.81      0.79      0.78       150

Cohen's kappa (OpenAI vs GT): 0.690

============================================================
CLAUDE vs GROUND TRUTH  (150/150 parseable)
============================================================
              precision    recall  f1-score   support

      Benign       0.66      1.00      0.79        50
  Suspicious       0.67      0.04      0.08        50
   Dangerous       0.63      0.90      0.74        50

    accuracy                           0.65       150
   macro avg       0.65      0.65      0.54       150
weighted avg       0.65      0.65      0.54       150

Cohen's kappa (Claude vs GT): 0.470

============================================================
INTER-MODEL AGREEMENT (Cohen's kappa)
============================================================
  Gemini vs OpenAI: kappa = 0.802  (n=137)
  Gemini vs Claude: kappa = 0.668  (n=137)
  OpenAI vs Claude: kappa = 0.577  (n=150)

DISAGREEMENT CASES:
  chatgpt.com: Gemini=Benign | OpenAI=Suspicious | Claude=Benign | GT=Benign
  x.com: Gemini=Benign | OpenAI=Suspicious | Claude=Benign | GT=Benign
  windowsupdate.com: Gemini=Benign | OpenAI=Suspicious | Claude=Benign | GT=Benign
  domaincontrol.com: Gemini=Suspicious | OpenAI=Dangerous | Claude=Benign | GT=Benign
  foogle.com: Gemini=Dangerous | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  aloudflare.com: Gemini=Suspicious | OpenAI=Benign | Claude=Dangerous | GT=Suspicious
  gacebook.com: Gemini=Benign | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  licrosoft.com: Gemini=Dangerous | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  hnstagram.com: Gemini=Dangerous | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  lail.ru: Gemini=Suspicious | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  minkedin.com: Gemini=Dangerous | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  fithub.com: Gemini=Dangerous | OpenAI=Dangerous | Claude=Benign | GT=Suspicious
  cing.com: Gemini=Dangerous | OpenAI=Dangerous | Claude=Benign | GT=Suspicious
  oetflix.com: Gemini=Dangerous | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  qinterest.com: Gemini=Benign | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  vikipedia.org: Gemini=Dangerous | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  qkype.com: Gemini=Suspicious | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  vordpress.org: Gemini=Suspicious | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  mive.com: Gemini=Dangerous | OpenAI=Dangerous | Claude=Benign | GT=Suspicious
  rpotify.com: Gemini=Dangerous | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  xahoo.com: Gemini=Suspicious | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  xoom.us: Gemini=Dangerous | OpenAI=Dangerous | Claude=Benign | GT=Suspicious
  caidu.com: Gemini=Suspicious | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  timeo.com: Gemini=Suspicious | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  xa.com: Gemini=Dangerous | OpenAI=Dangerous | Claude=Benign | GT=Suspicious
  fandi.net: Gemini=Suspicious | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  dastly.net: Gemini=Suspicious | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  oubleclick.net: Gemini=Suspicious | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  omaincontrol.com: Gemini=Suspicious | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  licrosoftonline.com: Gemini=Dangerous | OpenAI=Suspicious | Claude=Dangerous | GT=Suspicious
  sa.me: Gemini=Benign | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  ginx.org: Gemini=Suspicious | OpenAI=Suspicious | Claude=Benign | GT=Suspicious
  fricktransfer.com: Gemini=Unknown | OpenAI=Dangerous | Claude=Benign | GT=Dangerous
  consulting.wpconsult.co.uk: Gemini=Dangerous | OpenAI=Dangerous | Claude=Suspicious | GT=Dangerous
  khjtimberwork.shop: Gemini=Suspicious | OpenAI=Dangerous | Claude=Dangerous | GT=Dangerous
  jcachineseschool.org: Gemini=Dangerous | OpenAI=Dangerous | Claude=Benign | GT=Dangerous
  portalcredensialonline.zya.me: Gemini=Suspicious | OpenAI=Suspicious | Claude=Dangerous | GT=Dangerous
  genealogy.silverelk.net: Gemini=Dangerous | OpenAI=Dangerous | Claude=Benign | GT=Dangerous
  aldero.com: Gemini=Dangerous | OpenAI=Dangerous | Claude=Benign | GT=Dangerous

============================================================
ACCURACY SUMMARY
============================================================
  Gemini: 98/150 correct | 137/150 parseable | 13 Unknown
  OpenAI: 119/150 correct | 150/150 parseable | 0 Unknown
  Claude: 97/150 correct | 150/150 parseable | 0 Unknown

PER-CLASS ACCURACY
============================================================
  Benign (n=50) | Gemini=47/50 | OpenAI=46/50 | Claude=50/50
  Suspicious (n=50) | Gemini=14/50 | OpenAI=24/50 | Claude=2/50
  Dangerous (n=50) | Gemini=37/50 | OpenAI=49/50 | Claude=45/50

PER-BRAND BREAKDOWN (OpenAI accuracy)
============================================================
                          sum  count  mean
brand                                     
adobe                       1      2  0.50
allegro                     1      1  1.00
amazon                      2      3  0.67
apple                       2      3  0.67
azure                       1      2  0.50
baidu                       2      2  1.00
bing                        1      2  0.50
chatgpt                     0      2  0.00
cloudflare                  1      2  0.50
digicert                    2      2  1.00
docusign                    1      1  1.00
domaincontrol               1      2  0.50
doubleclick                 2      2  1.00
dropbox                     1      1  1.00
facebook                    5      5  1.00
fastly                      2      2  1.00
gandi                       2      2  1.00
github                      1      2  0.50
google                      2      2  1.00
icloud                      1      2  0.50
instagram                   2      2  1.00
internal_revenue_service    1      1  1.00
linkedin                    2      2  1.00
live                        1      2  0.50
mail                        2      2  1.00
microsoft                   2      2  1.00
microsoftonline             2      2  1.00
mozilla                     1      2  0.50
msn                         1      2  0.50
netflix                     2      2  1.00
nginx                       2      2  1.00
ntp                         1      2  0.50
office                      1      2  0.50
other                      40     41  0.98
pinterest                   2      2  1.00
qq                          1      2  0.50
roblox                      1      2  0.50
sharepoint                  2      2  1.00
skype                       2      2  1.00
spotify                     2      2  1.00
telekom                     1      2  0.50
tiktok                      1      2  0.50
twitter                     1      2  0.50
vimeo                       2      2  1.00
wa                          2      2  1.00
whatsapp                    1      2  0.50
wikipedia                   2      2  1.00
windowsupdate               0      2  0.00
wordpress                   2      2  1.00
workers                     1      2  0.50
x                           0      2  0.00
yahoo                       2      2  1.00
yandex                      1      2  0.50
youtube                     1      2  0.50
zoom                        1      2  0.50