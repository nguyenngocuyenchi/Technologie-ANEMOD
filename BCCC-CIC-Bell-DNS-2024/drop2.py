import pandas as pd  

data = pd.read_csv('verified_online.csv')


cols_to_drop = ['phish_id', 'phish_detail_url', 'submission_time', 'verified', 'verification_time', 'online', 'target']
data = data.drop(cols_to_drop)

output = 'verified_online.csv'
data.to_csv(output, index=False)