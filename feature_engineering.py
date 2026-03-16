import numpy as np
import math
import string
from scipy.stats import entropy
from collections import Counter
import re
import dns.resolver

FEATURES = [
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

VOWELS = set("aeiou")
CONSONANTS = set(c for c in string.ascii_lowercase if c not in VOWELS)

def character_entropy(domain):
    domain = domain.lower()
    freq = Counter(domain)
    probs = np.array(list(freq.values())) / len(domain)
    return entropy(probs, base=2)

def max_sequence(s, pattern):
    matches = re.findall(pattern, s)
    return max((len(m) for m in matches), default=0)

def max_continuous_same_char_len(s):
    max_len = 0
    current_len = 0
    last_char = None
    for char in s:
        if char == last_char:
            current_len += 1
        else:
            current_len = 1
            last_char = char
        max_len = max(max_len, current_len)
    return max_len

def extract_features_from_domain(domain: str) -> dict:
    features = {}
    d = domain.strip().lower()
    d_no_dot = d.replace(".", "")

    # lengths
    features["dns_domain_name_length"] = len(d)
    # subdomain length
    parts = d.split(".")
    subdomain = parts[0] if len(parts) > 2 else ""
    features["dns_subdomain_name_length"] = len(subdomain)

    # n-gram counts / ratios 
    uni_gram = len(set(d_no_dot))
    features["uni_gram_domain_name"] = uni_gram
    features["bi_gram_domain_name"] = len({d_no_dot[i:i+2] for i in range(len(d_no_dot)-1)})
    features["tri_gram_domain_name"] = len({d_no_dot[i:i+3] for i in range(len(d_no_dot)-2)})

    # numeric percentage
    digits = sum(ch.isdigit() for ch in d_no_dot)
    features["numerical_percentage"] = digits / len(d_no_dot)

    # character distribution 
    features["character_distribution"] = uni_gram / len(d_no_dot) if d_no_dot else 0.0

    # entropy
    features["character_entropy"] = character_entropy(d_no_dot)

    # continuous runs
    features["max_continuous_numeric_len"] = max_sequence(d_no_dot, r'\d+')
    features["max_continuous_alphabet_len"] = max_sequence(d_no_dot, r'[a-z]+')
    
    consonant_pattern = r'[{}]'.format("".join(CONSONANTS)) + '+'
    features["max_continuous_consonants_len"] = max_sequence(d_no_dot, consonant_pattern)
    
    features["max_continuous_same_alphabet_len"] = max_continuous_same_char_len(d_no_dot)
 

    # vowels / consonants
    v_count = sum(c in VOWELS for c in d_no_dot)
    c_count = sum(c in CONSONANTS for c in d_no_dot)
    features["vowels_consonant_ratio"] = v_count / c_count if c_count > 0 else 0.0

    features["conv_freq_vowels_consonants"] = (v_count + c_count) / len(d_no_dot) if d_no_dot else 0.0

    # DNS Records
    try:
        answers_A = dns.resolver.resolve(domain, 'A')
        A_records = sorted({str(rdata) for rdata in answers_A})
        features["distinct_A_records"] = len(A_records)
    except:
        features["distinct_A_records"] = 0

    try:
        answers_NS = dns.resolver.resolve(domain, 'NS')
        NS_records = sorted({str(rdata) for rdata in answers_NS})
        features["distinct_NS_records"] = len(NS_records)
    except:
        features["distinct_NS_records"] = 0
    
    # TTL stats
    try:
        resolver = dns.resolver.Resolver()
        response = resolver.resolve(domain, "A")
        ttls = [response.rrset.ttl]
        
        features["ttl_values_min"] = min(ttls)
        features["ttl_values_max"] = max(ttls)
        features["ttl_values_mean"] = sum(ttls)/len(ttls)
        features["ttl_values_variance"] = (
            sum((x - features["ttl_values_mean"])**2 for x in ttls)/len(ttls)
        )
    except:
        features["ttl_values_min"] = -1
        features["ttl_values_max"] = -1
        features["ttl_values_mean"] = -1
        features["ttl_values_variance"] = -1
    
    return {k: features[k] for k in FEATURES if k in features}


