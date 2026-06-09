import joblib
import requests
import streamlit as st
import pandas as pd
import time
import dns.resolver
import socket
import ssl
from datetime import datetime, timezone, timedelta
from bs4 import BeautifulSoup
from feature_engineering import extract_features_from_domain
from google import genai
from google.genai import types
from dotenv import load_dotenv
import os
import whois
from pathlib import Path

# CONFIGURATION & INITIALIZATION

st.set_page_config(layout="wide", page_title="Brand Protection Tool")


load_dotenv(dotenv_path=Path(__file__).parent / "api_key.env")
gemini_client = genai.Client(api_key=os.getenv("GOOGLE_API_KEY"))
GEMINI_MODEL = "gemini-2.5-flash"


SERP_API_KEY = os.getenv("SERP_API_KEY")
NEWS_API_KEY = os.getenv("NEWS_API_KEY")

SUSPICION_THRESHOLD = 40
RECENT_DAYS = 90
LOW_FOLLOWER_THRESHOLD = 100
SUSPICIOUS_KEYWORDS = ["official", "real", "verified", "authentic", "genuine"]


# UTILITY FUNCTIONS

def extract_key_content(html_text, max_chars=30000):
    if not html_text:
        return ""
    text = ' '.join(html_text.split())
    return text[:max_chars]


def safe_request(url, timeout=10, **kwargs):
    try:
        response = requests.get(url, timeout=timeout, **kwargs)
        if response.status_code == 200:
            return response
        return None
    except requests.RequestException:
        return None


# SEARCH FUNCTIONS

def search_google(query, api_key, num_pages=1):
    search_results = []
    for page in range(num_pages):
        params = {
            "engine": "google",
            "q": query,
            "api_key": api_key,
            "start": page * 10,
            "num": 10
        }
        response = safe_request("https://serpapi.com/search", params=params)
        if response:
            results = response.json().get("organic_results", [])
            search_results.extend(results)
    return search_results


def search_with_filter(topic, platform_filter, api_key, num_pages):
    query = f"{topic} {platform_filter}".strip()
    return search_google(query, api_key, num_pages)


def search_facebook(topic, api_key, num_pages=1):
    return search_with_filter(topic, "site:facebook.com", api_key, num_pages)


def search_instagram(topic, api_key, num_pages=1):
    return search_with_filter(topic, "site:instagram.com", api_key, num_pages)


def search_twitter(topic, api_key, num_pages=1):
    return search_with_filter(topic, "site:x.com OR site:twitter.com", api_key, num_pages)


# NEWS & SENTIMENT ANALYSIS

def fetch_news(company_name):
    url = (
        f"https://newsapi.org/v2/everything"
        f"?q={company_name}&apiKey={NEWS_API_KEY}&pageSize=10"
    )
    response = safe_request(url)
    if response:
        articles = response.json().get('articles', [])
        return [a for a in articles if a.get('description')]
    return []


def analyse_sentiment(content):
    if not content:
        return "No content to analyze."
    content = content[:2000]
    prompt = f'''Analyze sentiment (positive/negative/neutral) for this text. Focus on direct attacks against the company.

Text: {content}

Format:
Sentiment: [positive/negative/neutral]
Reason: [1 sentence]'''
    try:
        response = gemini_client.models.generate_content(model=GEMINI_MODEL, contents=prompt)
        return response.text
    except Exception:
        return "Analysis unavailable"


def display_news(articles):
    if not articles:
        st.info("No news articles found.")
        return
    for article in articles:
        st.subheader(article['title'])
        st.write(f"**Description:** {article['description']}")
        st.markdown(f"**URL:** [{article['url']}]({article['url']})")
        if article.get('description'):
            with st.spinner("Analyzing sentiment..."):
                sentiment = analyse_sentiment(article['description'])
                st.write(f"**Sentiment:** {sentiment}")
        st.divider()


def fetch_page_content(url):
    response = safe_request(url)
    if response:
        soup = BeautifulSoup(response.text, 'html.parser')
        for tag in soup(['script', 'style', 'nav', 'footer']):
            tag.decompose()
        return soup.get_text(separator=' ', strip=True)
    return None


def analyse_topic(topic, message):
    if not message:
        return "No content to analyze."
    message = extract_key_content(message, max_chars=3000)
    prompt = f'''Topic: {topic}

Content: {message}

Provide:
1. Summary (1 sentence)
2. Risks/concerns (if any)

Keep response under 100 words.'''
    try:
        response = gemini_client.models.generate_content(model=GEMINI_MODEL, contents=prompt)
        return response.text
    except Exception:
        return "Analysis unavailable"


# DOMAIN SECURITY
def get_suspect_domains(domain, num_domains=5):
    try:
        hex_response = safe_request(f"https://dnstwister.report/api/to_hex/{domain}")
        if not hex_response:
            return []
        hex_domain = hex_response.json().get("domain_as_hexadecimal")
        if not hex_domain:
            return []

        fuzz_response = safe_request(
            f"https://dnstwister.report/api/fuzz/{hex_domain}", timeout=15
        )
        if not fuzz_response:
            return []

        fuzzy_domains = fuzz_response.json().get("fuzzy_domains", [])
        if not fuzzy_domains:
            return []

        domain_data = []

        for entry in fuzzy_domains[:num_domains]:
            domain_name = (
                entry.get("domain-name") or entry.get("domain") or entry.get("name")
            )
            if not domain_name:
                continue

            dns_info = get_dns_data(entry.get("domain_as_hexadecimal", ""))

            whois_info = get_whois_silent(domain_name)

            dns_records = get_dns_records(domain_name)

            ssl_info = get_ssl_certificate(domain_name)

            ml_label, _ = classify_domain_ml(domain_name)

            html_content = scrape_website_raw(domain_name)

            analysis_result = analyze_domain_full(
                domain_name, ml_label, whois_info,
                dns_records, ssl_info, html_content
            )

            domain_data.append({
                "domain": domain_name,
                "ip": dns_info.get("ip", "N/A"),
                "is_parked": dns_info.get("is_parked", False),
                "parked_score": dns_info.get("parked_score", 0),
                "parked_score_text": dns_info.get("parked_score_text", "Unknown"),
                "redirects": dns_info.get("redirects", False),
                "redirects_to": dns_info.get("redirects_to", "N/A"),
                "ml_label": ml_label,
                "analysis": analysis_result,
                "Source": "DNSTwister API"
            })

            time.sleep(0.3)

        return domain_data

    except Exception as e:
        st.warning(f"Domain scan failed: {e}")
        return []


def get_whois_silent(domain):
    """WHOIS without Streamlit warnings — for batch scanning."""
    try:
        w = whois.whois(domain)

        def get_date(f):
            if isinstance(f, list): f = f[0]
            if f: return f if isinstance(f, str) else f.strftime("%Y-%m-%d")
            return "Unknown"

        def get_list(f):
            if f is None: return []
            if isinstance(f, str): return [f]
            return list(f) if f else []

        def get_str(f):
            if isinstance(f, list): return ", ".join(str(x) for x in f if x)
            return str(f) if f else "Unknown"

        return {
            "domain": domain,
            "registrar": w.registrar or "Unknown",
            "creation_date": get_date(w.creation_date),
            "expiration_date": get_date(w.expiration_date),
            "last_changed": get_date(w.updated_date),
            "status": get_str(w.status),
            "dnssec": str(w.dnssec) if w.dnssec else "Not configured",
            "nameservers": get_list(w.name_servers),
        }
    except Exception:
        return None


def classify_domain_ml(domain):
    """
    x <- EXTRACT_FEATURES(d, r)
    y_hat <- XGBOOST(x)
    Returns (label_string, prediction_int).
    """
    if ml_model is None:
        return "Unknown", -1
    try:
        features = extract_features_from_domain(domain)
        used_features = list(ml_model.feature_names_in_)
        missing = [f for f in used_features if f not in features]
        if missing:
            return "Unknown", -1
        df = pd.DataFrame(
            [[features[f] for f in used_features]], columns=used_features
        )
        prediction = int(ml_model.predict(df)[0])
        label = {0: "Benign", 1: "Phishing"}.get(prediction, "Unknown")
        return label, prediction
    except Exception:
        return "Unknown", -1


def scrape_website_raw(domain):
    """h <- FETCH_HTML(d)"""
    try:
        response = requests.get(f"http://{domain}", timeout=5)
        if response.status_code == 200:
            soup = BeautifulSoup(response.text, 'html.parser')
            for tag in soup(['script', 'style', 'nav', 'footer']):
                tag.decompose()
            return soup.get_text(separator=' ', strip=True)
    except requests.RequestException:
        pass
    return None


def analyze_domain_full(domain, ml_label, whois_info, dns_records, ssl_info, html_content):
    """
    v <- GEMINI(y_hat, w, r, s, h)
    Passes the full evidence bundle so Gemini can perform
    cross-signal reasoning across technical and content signals.
    """
    # Format WHOIS summary
    whois_summary = "Unavailable"
    if whois_info:
        whois_summary = (
            f"Registrar: {whois_info.get('registrar', 'Unknown')}, "
            f"Created: {whois_info.get('creation_date', 'Unknown')}, "
            f"Expires: {whois_info.get('expiration_date', 'Unknown')}, "
            f"DNSSEC: {whois_info.get('dnssec', 'Unknown')}"
        )

    # Format DNS summary
    dns_summary = "Unavailable"
    if dns_records:
        a_rec = dns_records.get('A') or []
        mx_rec = dns_records.get('MX') or []
        ns_rec = dns_records.get('NS') or []
        dns_summary = (
            f"A: {', '.join(a_rec[:3]) or 'None'}, "
            f"MX: {', '.join(mx_rec[:2]) or 'None'}, "
            f"NS: {', '.join(ns_rec[:2]) or 'None'}"
        )

    # Format SSL summary
    ssl_summary = "Unavailable"
    if ssl_info and 'error' not in ssl_info:
        ssl_summary = (
            f"Issuer: {ssl_info.get('issuer', 'Unknown')}, "
            f"Valid: {ssl_info.get('valid_from', '?')} to {ssl_info.get('valid_to', '?')}"
        )
    elif ssl_info:
        ssl_summary = ssl_info.get('error', 'Unavailable')

    # Format HTML excerpt
    html_excerpt = extract_key_content(html_content or "", max_chars=1500)
    if not html_excerpt:
        html_excerpt = "No content available"

    prompt = f'''You are a domain security analyst. Assess this domain for brand abuse.

Domain: {domain}
ML classification: {ml_label}

WHOIS: {whois_summary}
DNS records: {dns_summary}
SSL certificate: {ssl_summary}

Website content (truncated):
{html_excerpt}

Provide a structured verdict:
1. ML classification summary (1 sentence)
2. Domain risk assessment: is the registration pattern suspicious?
   (recent creation, anonymous registrar, no DNSSEC)
3. Infrastructure analysis: DNS and SSL anomalies
4. Content analysis: misleading or phishing indicators in HTML
5. Final verdict: Benign / Suspicious / Dangerous + 1-sentence reason

Keep total response under 200 words.'''

    try:
        response = gemini_client.models.generate_content(model=GEMINI_MODEL, contents=prompt)
        return response.text
    except Exception:
        return "Analysis unavailable"


def get_dns_data(domain_hex):
    """p <- PARKING_SCORE(d) via DNSTwister API."""
    dns_info = {
        "ip": "N/A",
        "is_parked": False,
        "parked_score": 0,
        "parked_score_text": "Unknown"
    }
    if not domain_hex:
        return dns_info

    ip_response = safe_request(f"https://dnstwister.report/api/ip/{domain_hex}")
    if ip_response:
        dns_info["ip"] = ip_response.json().get("ip", "N/A")

    parked_response = safe_request(f"https://dnstwister.report/api/parked/{domain_hex}")
    if parked_response:
        parked_data = parked_response.json()
        score = parked_data.get("score", 0)
        dns_info["parked_score"] = score
        dns_info["parked_score_text"] = parked_data.get("score_text", "Unknown")
        dns_info["is_parked"] = score > 50
        dns_info["redirects"] = parked_data.get("redirects", False)
        dns_info["redirects_to"] = parked_data.get("redirects_to")

    return dns_info


def display_suspect_domains(suspect_domains):
    if not suspect_domains:
        st.info("No suspect domains found.")
        return
    df = pd.DataFrame(suspect_domains)
    cols = [
        c for c in
        ['domain', 'ip', 'ml_label', 'is_parked', 'parked_score',
         'parked_score_text', 'redirects']
        if c in df.columns
    ]
    st.dataframe(df[cols], width='stretch')


# WHOIS & DNS FUNCTIONS (manual domain info panel)

def get_whois(domain):
    """WHOIS with Streamlit warning — used in the Domain Information panel."""
    try:
        w = whois.whois(domain)

        def get_date(f):
            if isinstance(f, list): f = f[0]
            if f: return f if isinstance(f, str) else f.strftime("%Y-%m-%d")
            return "Unknown"

        def get_list(f):
            if f is None: return []
            if isinstance(f, str): return [f]
            return list(f) if f else []

        def get_str(f):
            if isinstance(f, list): return ", ".join(str(x) for x in f if x)
            return str(f) if f else "Unknown"

        return {
            "domain": domain,
            "registrar": w.registrar or "Unknown",
            "creation_date": get_date(w.creation_date),
            "expiration_date": get_date(w.expiration_date),
            "last_changed": get_date(w.updated_date),
            "status": get_str(w.status),
            "dnssec": str(w.dnssec) if w.dnssec else "Not configured",
            "nameservers": get_list(w.name_servers),
            "registrant": w.name or "Unknown"
        }

    except Exception as e:
        st.warning(f"WHOIS lookup failed: {e}")
        return None


def get_dns_records(domain):
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5
    records = {}
    for record_type in ["A", "AAAA", "TXT", "MX", "NS", "CNAME"]:
        try:
            answer = resolver.resolve(domain, record_type)
            records[record_type] = [r.to_text() for r in answer]
        except Exception:
            records[record_type] = None
    return records


def get_ssl_certificate(domain):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssl_sock:
                cert = ssl_sock.getpeercert()
        issuer = dict(x[0] for x in cert.get("issuer", []))
        valid_from = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
        valid_to = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        return {
            "domain": domain,
            "issuer": issuer.get("commonName", "Unknown"),
            "valid_from": valid_from.strftime("%Y-%m-%d"),
            "valid_to": valid_to.strftime("%Y-%m-%d"),
        }
    except Exception as e:
        return {"error": f"SSL certificate unavailable: {str(e)}"}


# MACHINE LEARNING

@st.cache_resource
def load_model():
    try:
        model = joblib.load("model/dns_model_xgbclassifier.pkl")
        encoder = joblib.load("model/label_encoder_xgbclassifier.pkl")
        return model, encoder
    except FileNotFoundError:
        st.error("ML model not found. Please ensure model files are in the 'model' directory.")
        return None, None


ml_model, label_encoder = load_model()


# SOCIAL MEDIA ANALYSIS

def is_recent(created_time, days=RECENT_DAYS):
    if not created_time:
        return False
    try:
        for fmt in ["%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S+0000"]:
            try:
                created_dt = datetime.strptime(created_time, fmt)
                break
            except ValueError:
                continue
        else:
            created_dt = datetime.strptime(created_time[:19], "%Y-%m-%dT%H:%M:%S")
            created_dt = created_dt.replace(tzinfo=timezone.utc)
    except Exception:
        return False
    return (datetime.now(timezone.utc) - created_dt) <= timedelta(days=days)


def calculate_suspicion_score(account):
    score = 0
    reasons = []
    name = account.get("name", "").lower()
    description = account.get("description", "")
    created_time = account.get("created_time")
    fans = account.get("fans", 0)

    if any(char.isdigit() for char in name):
        score += 30
        reasons.append("Name contains numbers")
    if not description or len(description.strip()) < 10:
        score += 25
        reasons.append("Minimal or no description")
    if is_recent(created_time, days=RECENT_DAYS):
        score += 20
        reasons.append("Recently created account")
    if fans < LOW_FOLLOWER_THRESHOLD:
        score += 15
        reasons.append(f"Low follower count ({fans})")
    if any(kw in name for kw in SUSPICIOUS_KEYWORDS):
        score += 10
        reasons.append("Suspicious keywords in name")

    return min(score, 100), reasons


def is_suspicious_account(account):
    score, _ = calculate_suspicion_score(account)
    return score >= SUSPICION_THRESHOLD


def _score_accounts(accounts):
    for account in accounts:
        score, reasons = calculate_suspicion_score(account)
        account["suspicion_score"] = score
        account["suspicion_reasons"] = reasons
        account["is_suspicious"] = score >= SUSPICION_THRESHOLD
    return accounts


def search_social_media_accounts(company_name, platform="facebook", num_results=10):
    query = f"{company_name} site:{platform}.com"
    search_results = search_google(query, SERP_API_KEY, num_pages=1)
    accounts = []
    for res in search_results:
        accounts.append({
            "name": res.get("title", "Unknown"),
            "link": res.get("link", "N/A"),
            "description": res.get("snippet", "No description"),
        })
    return accounts[:num_results]


def get_facebook_fake_accounts(company_name, limit=10):
    accounts = search_social_media_accounts(
        company_name, platform="facebook", num_results=limit
    )
    return _score_accounts(accounts)


def get_suspicious_accounts(company_name, platform="facebook", num_results=10):
    accounts = search_social_media_accounts(company_name, platform, num_results)
    return [acc for acc in _score_accounts(accounts) if acc["is_suspicious"]]


# STREAMLIT UI

def main():
    st.title("🛡️ Brand Protection Tool")
    st.caption("Monitor your brand's digital presence across domains, news, and social media")

    st.subheader("Company Information")
    col_input1, col_input2 = st.columns(2)
    with col_input1:
        company_name = st.text_input("Company Name", placeholder="e.g., Acme Corporation")
    with col_input2:
        company_domain = st.text_input("Company Domain", placeholder="e.g., example.com")

    tab1, tab2, tab3 = st.tabs([
        "📰 Reputation & Media",
        "🌐 Domain Security",
        "👥 Social Network"
    ])

    # TAB 1: REPUTATION & MEDIA
    with tab1:
        col1, col2 = st.columns([1, 1])

        with col1:
            st.subheader("News Monitoring")
            with st.form("news_form"):
                st.caption("Monitor news articles about your brand")
                submit_news = st.form_submit_button("🔍 Search News", width='stretch')

            st.subheader("Topic Research")
            with st.form("topic_form"):
                st.caption("Research specific topics related to your brand")
                topic = st.text_input("Topic", placeholder="e.g., product launch, lawsuit")
                analyse_topic_button = st.form_submit_button("🔍 Search Topic", width='stretch')

            st.subheader("Social Media Mentions")
            with st.form("social_media_form"):
                st.caption("Find articles about your brand on social platforms")
                topic_media = st.text_input("Topic", placeholder="e.g., customer service")
                source = st.selectbox("Platform", ["Twitter", "Facebook", "Instagram"])
                num_results = st.number_input("Number of results", 1, 20, 5)
                analyse_topic_media_button = st.form_submit_button("🔍 Search", width='stretch')

        with col2:
            if submit_news and company_name:
                with st.spinner("Fetching news articles..."):
                    articles = fetch_news(company_name)
                if articles:
                    st.success(f"Found {len(articles)} articles")
                    display_news(articles)
                else:
                    st.info("No news articles found for this company.")

            if topic and analyse_topic_button and company_name:
                with st.spinner("Researching topic..."):
                    query = f"{company_name} {topic}"
                    search_results = search_google(query, SERP_API_KEY, 1)[:5]
                if search_results:
                    st.success(f"Found {len(search_results)} results")
                    for result in search_results:
                        st.subheader(result["title"])
                        st.markdown(f"[{result['link']}]({result['link']})")
                        st.write(result.get("snippet", ""))
                        content = fetch_page_content(result["link"])
                        if content:
                            analysis = analyse_topic(topic, content)
                            st.info(analysis)
                        st.divider()
                else:
                    st.info("No results found for this topic.")

            if topic_media and analyse_topic_media_button and company_name:
                query_media = f"{company_name} {topic_media}"
                with st.spinner(f"Searching {source}..."):
                    if source == "Twitter":
                        results = search_twitter(query_media, SERP_API_KEY, 2)
                    elif source == "Facebook":
                        results = search_facebook(query_media, SERP_API_KEY, 2)
                    else:
                        results = search_instagram(query_media, SERP_API_KEY, 2)

                if results:
                    st.success(f"Found {len(results[:num_results])} results")
                    for result in results[:num_results]:
                        st.write(f"**{result.get('title', 'Untitled')}**")
                        st.markdown(f"[{result.get('link')}]({result.get('link')})")
                        st.write(result.get("snippet", ""))
                        content = fetch_page_content(result["link"])
                        if content:
                            analysis = analyse_topic(topic_media, content)
                            st.info(analysis)
                        st.divider()
                else:
                    st.info(f"No results found on {source}.")

    # TAB 2: DOMAIN SECURITY
    with tab2:
        col1, col2 = st.columns([1, 1])

        with col1:
            st.subheader("Typosquatting Detection")
            with st.form("typosquatting_form"):
                st.caption("Detect domains similar to yours that may be typosquatting")
                num_suspect_domains = st.number_input("Domains to check", 1, 20, 5)
                check_domain_button = st.form_submit_button(
                    "🔍 Scan for Typosquatting", width='stretch'
                )

            st.subheader("Domain Information")
            with st.form("whois_form"):
                st.caption("View registration and DNS information")
                check_whois_button = st.form_submit_button(
                    "📋 Get Domain Info", width='stretch'
                )

            st.subheader("ML Classification")
            with st.form("ml_form"):
                st.caption("Use machine learning to classify domain risk")
                detect_button = st.form_submit_button(
                    "🤖 Classify Domain", width='stretch'
                )

        with col2:
            if check_domain_button and company_domain:
                with st.spinner("Scanning for typosquatting domains..."):
                    suspect_domains = get_suspect_domains(company_domain, num_suspect_domains)
                if suspect_domains:
                    st.success(f"Found {len(suspect_domains)} potential typosquatting domains")
                    display_suspect_domains(suspect_domains)
                    st.subheader("Detailed Analysis")
                    df = pd.DataFrame(suspect_domains)
                    for _, row in df.iterrows():
                        with st.expander(f"🔍 {row['domain']}", expanded=False):
                            st.info(row['analysis'])
                else:
                    st.info("No typosquatting domains detected.")

            if check_whois_button and company_domain:
                st.session_state['whois'] = get_whois(company_domain)
                st.session_state['dns'] = get_dns_records(company_domain)
                st.session_state['ssl'] = get_ssl_certificate(company_domain)

                whois_info = st.session_state['whois']
                if whois_info:
                    st.subheader("Domain Identity (WHOIS)")
                    st.write(f"**Domain:** {whois_info.get('domain', 'N/A')}")
                    st.write(f"**Registrar:** {whois_info.get('registrar', 'Unknown')}")
                    st.write(f"**Creation date:** {whois_info.get('creation_date', 'Unknown')}")
                    st.write(f"**Expiration date:** {whois_info.get('expiration_date', 'Unknown')}")
                    st.write(f"**Last changed:** {whois_info.get('last_changed', 'Unknown')}")
                    st.write(f"**Status:** {whois_info.get('status', 'Unknown')}")
                    st.write(f"**DNSSEC:** {whois_info.get('dnssec', 'Not configured')}")
                    nameservers = whois_info.get('nameservers', [])
                    st.write(
                        f"**Nameservers:** "
                        f"{', '.join(nameservers) if nameservers else 'None configured'}"
                    )
                else:
                    st.warning("⚠️ Unable to retrieve WHOIS information for this domain")

                dns_records_info = st.session_state['dns']
                if dns_records_info:
                    st.subheader("DNS Records")
                    for rtype in ["A", "AAAA", "TXT", "MX", "NS", "CNAME"]:
                        st.write(f"**{rtype}:** {dns_records_info.get(rtype, 'None')}")

                ssl_info = st.session_state['ssl']
                if ssl_info and 'error' not in ssl_info:
                    st.subheader("SSL Certificate")
                    st.write(f"**Issuer (CA):** {ssl_info.get('issuer', 'Unavailable')}")
                    st.write(f"**Valid From:** {ssl_info.get('valid_from', 'Unavailable')}")
                    st.write(f"**Valid To:** {ssl_info.get('valid_to', 'Unavailable')}")
                elif ssl_info:
                    st.info(f"ℹ️ SSL: {ssl_info.get('error', 'Not available')}")

            if detect_button and company_domain and ml_model:
                with st.spinner("Analyzing domain with ML..."):

                    ml_label, prediction = classify_domain_ml(company_domain)

                    st.subheader("🤖 ML Classification Result")
                    if prediction == 0:
                        st.success("✅ Domain classified as **Benign**")
                    elif prediction == 1:
                        st.error("⚠️ Domain classified as **Phishing**")
                    else:
                        st.warning(f"❓ Unknown classification: {prediction}")

                    whois_info = (
                        st.session_state.get('whois') or get_whois(company_domain)
                    )
                    dns_records = (
                        st.session_state.get('dns') or get_dns_records(company_domain)
                    )
                    ssl_info = (
                        st.session_state.get('ssl') or get_ssl_certificate(company_domain)
                    )

                    html_content = scrape_website_raw(company_domain)
                    if not html_content:
                        st.caption(
                            "Could not fetch page content — "
                            "analysis based on technical signals only."
                        )

                    st.subheader("🤖 AI Analysis")
                    with st.spinner("Analyzing with AI..."):
                        ai_result = analyze_domain_full(
                            company_domain, ml_label,
                            whois_info, dns_records, ssl_info, html_content
                        )
                        st.info(ai_result)

    # TAB 3: SOCIAL NETWORKS
    with tab3:
        col1, col2 = st.columns([1, 1])

        with col1:
            st.subheader("Account Detection")
            with st.form("social_accounts_form"):
                st.caption("Find and analyze social media accounts related to your brand")
                platform = st.selectbox("Platform", ["Facebook"])
                num_accounts = st.number_input("Accounts to analyze", 1, 20, 10)
                check_button = st.form_submit_button(
                    "🔍 Search Accounts", width='stretch'
                )
                st.info(
                    "**Suspicion Score:**\n"
                    "- 0–39: Low risk\n"
                    "- 40–69: Medium risk\n"
                    "- 70–100: High risk"
                )

        with col2:
            if check_button and company_name:
                with st.spinner(f"Searching {platform}..."):
                    if platform.lower() == "facebook":
                        accounts = get_facebook_fake_accounts(company_name, num_accounts)
                    else:
                        accounts = _score_accounts(
                            search_social_media_accounts(
                                company_name, platform.lower(), num_accounts
                            )
                        )

                if accounts:
                    suspicious_count = sum(
                        1 for a in accounts if a.get("is_suspicious", False)
                    )
                    st.success(f"✅ Found {len(accounts)} account(s)")
                    if suspicious_count > 0:
                        st.warning(f"⚠️ {suspicious_count} suspicious account(s) detected")
                    else:
                        st.info("ℹ️ No highly suspicious accounts found")

                    accounts.sort(key=lambda x: x.get("suspicion_score", 0), reverse=True)

                    for acc in accounts:
                        score = acc.get("suspicion_score", 0)
                        if score >= 70:
                            icon, risk_level = "🔴", "HIGH RISK"
                        elif score >= SUSPICION_THRESHOLD:
                            icon, risk_level = "🟡", "MEDIUM RISK"
                        else:
                            icon, risk_level = "🟢", "LOW RISK"

                        with st.expander(
                            f"{icon} {acc.get('name', 'Unknown')} "
                            f"— Score: {score}/100 ({risk_level})",
                            expanded=(score >= 70)
                        ):
                            st.markdown(f"**Name:** {acc.get('name', 'N/A')}")
                            link = acc.get('link', 'N/A')
                            if link != 'N/A':
                                st.markdown(f"**Link:** [{link}]({link})")
                            st.markdown(
                                f"**Description:** {acc.get('description', 'No description')}"
                            )
                            if acc.get('created_time') and acc['created_time'] != 'Unknown':
                                st.markdown(f"**Created:** {acc['created_time']}")
                            if 'fans' in acc:
                                st.markdown(f"**Followers:** {acc['fans']:,}")
                            st.markdown(f"**Suspicion Score:** {score}/100")
                            if acc.get("suspicion_reasons"):
                                st.markdown("**Risk Indicators:**")
                                for reason in acc["suspicion_reasons"]:
                                    st.markdown(f"- {reason}")
                            st.divider()
                else:
                    st.info("No accounts found. Try a different search term.")


if __name__ == "__main__":
    main()


#python3 -m venv .venv
#source .venv/bin/activate
