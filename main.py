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
import google.generativeai as genai
from dotenv import load_dotenv
import os
import whois

# ============================================================================
# CONFIGURATION & INITIALIZATION
# ============================================================================

st.set_page_config(layout="wide", page_title="Brand Protection Tool")

# Load API keys
load_dotenv(dotenv_path="google_api_key.env")
genai.configure(api_key=os.getenv("GOOGLE_API_KEY"))

# Initialize Gemini
gemini_model = genai.GenerativeModel('models/gemini-2.5-flash')

# API Keys
SERP_API_KEY = 'YOUR_SERPAPI_KEY'
NEWS_API_KEY = 'YOUR_NEWSAPI_KEY'

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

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


# ============================================================================
# SEARCH FUNCTIONS
# ============================================================================

# Google search via SerpAPI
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


# ============================================================================
# NEWS & SENTIMENT ANALYSIS
# ============================================================================

# Fetch news articles from NewsAPI
def fetch_news(company_name):
    url = f"https://newsapi.org/v2/everything?q={company_name}&apiKey={NEWS_API_KEY}&pageSize=10"
    response = safe_request(url)
    
    if response:
        articles = response.json().get('articles', [])
        return [a for a in articles if a.get('description')]
    return []

# Analyze sentiment using Gemini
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
        response = gemini_model.generate_content(prompt)
        return response.text
    except Exception as e:
        return "Analysis unavailable"

# Display news articles with sentiment analysis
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

# Analyze topic with Gemini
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
        response = gemini_model.generate_content(prompt)
        return response.text
    except Exception:
        return "Analysis unavailable"


# ============================================================================
# DOMAIN SECURITY FUNCTIONS
# ============================================================================

def get_suspect_domains(domain, num_domains=5):
    try:
        # Convert domain to hex
        hex_response = safe_request(f"https://dnstwister.report/api/to_hex/{domain}")
        if not hex_response:
            return []

        hex_domain = hex_response.json().get("domain_as_hexadecimal")
        if not hex_domain:
            return []

        # Get fuzzy domains
        fuzz_response = safe_request(f"https://dnstwister.report/api/fuzz/{hex_domain}", timeout=15)
        if not fuzz_response:
            return []

        fuzzy_domains = fuzz_response.json().get("fuzzy_domains", [])
        if not fuzzy_domains:
            return []

        # Analyze each domain
        domain_data = []
        for entry in fuzzy_domains[:num_domains]:
            domain_name = entry.get("domain-name") or entry.get("domain") or entry.get("name")
            if not domain_name:
                continue

            # Get DNS info
            dns_info = get_dns_data(entry.get("domain_as_hexadecimal", ""))
            
            # Scrape website content
            content = scrape_website(domain_name)
            
            # Analyze with AI
            if content:
                analysis_result = analyze_domain_content(content)
            else:
                analysis_result = "No content available"

            domain_data.append({
                "domain": domain_name,
                "ip": dns_info.get("ip", "N/A"),
                "is_parked": dns_info.get("is_parked", False),
                "parked_score": dns_info.get("parked_score", 0),
                "parked_score_text": dns_info.get("parked_score_text", "Unknown"),
                "redirects": dns_info.get("redirects", False),
                "redirects_to": dns_info.get("redirects_to", "N/A"),
                "analysis": analysis_result,
                "Source": "DNSTwister API"
            })
            
            time.sleep(0.3)  
        return domain_data

    except Exception:
        return []

# Get DNS and parking information from DNSTwister
def get_dns_data(domain_hex):
    dns_info = {
        "ip": "N/A",
        "is_parked": False,
        "parked_score": 0,
        "parked_score_text": "Unknown"
    }

    if not domain_hex:
        return dns_info

    # Get IP
    ip_response = safe_request(f"https://dnstwister.report/api/ip/{domain_hex}")
    if ip_response:
        dns_info["ip"] = ip_response.json().get("ip", "N/A")
    
    # Get parking status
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

# Scrape website content
def scrape_website(domain):
    response = safe_request(f"http://{domain}")
    if response:
        soup = BeautifulSoup(response.text, 'html.parser')
        for tag in soup(['script', 'style', 'nav', 'footer']):
            tag.decompose()
        return soup.get_text(separator=' ', strip=True)
    return None

# Analyze domain content with Gemini
def analyze_domain_content(message):
    if not message:
        return "No content"
    message = extract_key_content(message, max_chars=2000)
    
    prompt = f'''Analyze this website content:

    {message}

    Answer briefly:
    1. Sentiment: positive/negative/neutral
    2. Typosquatting risk: yes/no + why
    3. Misleading info: yes/no

    Keep under 80 words.'''
    
    try:
        response = gemini_model.generate_content(prompt)
        return response.text
    except Exception:
        return "Analysis unavailable"


def display_suspect_domains(suspect_domains):
    if not suspect_domains:
        st.info("No suspect domains found.")
        return
    
    df = pd.DataFrame(suspect_domains)
    cols = [c for c in ['domain', 'ip', 'is_parked', 'parked_score', 'parked_score_text', 'redirects'] if c in df.columns]
    st.dataframe(df[cols], use_container_width=True)


# ============================================================================
# WHOIS & DNS FUNCTIONS
# ============================================================================

def get_whois(domain):
    try:
        w = whois.whois(domain)
        
        # Handle dates
        def get_date(date_field):
            if isinstance(date_field, list):
                date_field = date_field[0]
            if date_field:
                if isinstance(date_field, str):
                    return date_field
                return date_field.strftime("%Y-%m-%d")
            return "Unknown"
        
        # Handle lists/strings
        def get_list(field):
            if field is None:
                return []
            if isinstance(field, str):
                return [field]
            return list(field) if field else []
        
        def get_str(field):
            if isinstance(field, list):
                return ", ".join(str(x) for x in field if x)
            return str(field) if field else "Unknown"
        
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
        pass 

# Get DNS records for domain
def get_dns_records(domain):
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5
    
    records = {}
    record_types = ["A", "AAAA", "TXT", "MX", "NS", "CNAME"]
    
    for record_type in record_types:
        try:
            answer = resolver.resolve(domain, record_type)
            records[record_type] = [r.to_text() for r in answer]
        except Exception:
            records[record_type] = None
    
    return records

# Get SSL certificate information
def get_ssl_certificate(domain):
    ctx = ssl.create_default_context()

    try:
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssl_sock:
                cert = ssl_sock.getpeercert()

        issuer = dict(x[0] for x in cert.get("issuer", []))
        issuer_cn = issuer.get("commonName", "Unknown")

        valid_from = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
        valid_to = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")

        return {
            "domain": domain,
            "issuer": issuer_cn,
            "valid_from": valid_from.strftime("%Y-%m-%d"),
            "valid_to": valid_to.strftime("%Y-%m-%d"),
        }
    except Exception as e:
        return {"error": f"SSL certificate unavailable: {str(e)}"}


# ============================================================================
# MACHINE LEARNING
# ============================================================================

# Load ML model and encoder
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

# Analyze domain with ML + Gemini
def analyze_domain_ml(message):
    if not message:
        return "No content"
    message = extract_key_content(message, max_chars=1500)
    prompt = f'''Domain analysis:

    {message}

    Provide brief report:
    1. Classification: Benign/Phishing
    2. Risk level: Low/Medium/High
    3. Reason (1 sentence)

    Under 60 words.'''
    
    try:
        response = gemini_model.generate_content(prompt)
        return response.text
    except Exception:
        return "Analysis unavailable"


# ============================================================================
# SOCIAL MEDIA ANALYSIS
# ============================================================================

def is_recent(created_time, days=30):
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
    
    # Name contains numbers (30 points)
    if any(char.isdigit() for char in name):
        score += 30
        reasons.append("Name contains numbers")
    
    # No description (25 points)
    if not description or len(description.strip()) < 10:
        score += 25
        reasons.append("Minimal or no description")
    
    # Recently created (20 points)
    if is_recent(created_time, days=90):
        score += 20
        reasons.append("Recently created account")
    
    # Very low follower count (15 points)
    if fans < 100:
        score += 15
        reasons.append(f"Low follower count ({fans})")
    
    # Suspicious keywords in name
    suspicious_keywords = ["official", "real", "verified", "authentic", "genuine"]
    if any(keyword in name for keyword in suspicious_keywords):
        score += 10
        reasons.append("Suspicious keywords in name")
    
    return min(score, 100), reasons


def is_suspicious_account(account):
    score, _ = calculate_suspicion_score(account)
    return score >= 40  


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
    accounts = search_social_media_accounts(company_name, platform="facebook", num_results=limit)
    
    for account in accounts:
        score, reasons = calculate_suspicion_score(account)
        account["suspicion_score"] = score
        account["suspicion_reasons"] = reasons
        account["is_suspicious"] = score >= 40
    
    return accounts


def get_suspicious_accounts(company_name, platform="facebook", num_results=10):
    accounts = search_social_media_accounts(company_name, platform, num_results)
    
    for account in accounts:
        score, reasons = calculate_suspicion_score(account)
        account["suspicion_score"] = score
        account["suspicion_reasons"] = reasons
        account["is_suspicious"] = score >= 40
    
    return [acc for acc in accounts if acc["is_suspicious"]]


# ============================================================================
# STREAMLIT UI
# ============================================================================

def main():
    st.title("🛡️ Brand Protection Tool")
    st.caption("Monitor your brand's digital presence across domains, news, and social media")

    # Company details input
    st.subheader("Company Information")
    col_input1, col_input2 = st.columns(2)
    
    with col_input1:
        company_name = st.text_input("Company Name", placeholder="e.g., Acme Corporation")
    
    with col_input2:
        company_domain = st.text_input("Company Domain", placeholder="e.g., example.com")

    # Main tabs
    tab1, tab2, tab3 = st.tabs([
        "📰 Reputation & Media",
        "🌐 Domain Security",    
        "👥 Social Network"    
    ])

    # ========================================================================
    # TAB 1: REPUTATION & MEDIA
    # ========================================================================
    with tab1:
        col1, col2 = st.columns([1, 1])

        with col1:
            st.subheader("News Monitoring")
            
            with st.form("news_form"):
                st.caption("Monitor news articles about your brand")
                submit_news = st.form_submit_button("🔍 Search News", use_container_width=True)

            st.subheader("Topic Research")
            with st.form("topic_form"):
                st.caption("Research specific topics related to your brand")
                topic = st.text_input("Topic", placeholder="e.g., product launch, lawsuit")
                analyse_topic_button = st.form_submit_button("🔍 Search Topic", use_container_width=True)

            st.subheader("Social Media Mentions")
            with st.form("social_media_form"):
                st.caption("Find articles about your brand on social platforms")
                topic_media = st.text_input("Topic ", placeholder="e.g., customer service")
                source = st.selectbox("Platform", ["Twitter", "Facebook", "Instagram"])
                num_results = st.number_input("Number of results", 1, 20, 5)
                analyse_topic_media_button = st.form_submit_button("🔍 Search", use_container_width=True)

        with col2:
            # News Articles
            if submit_news and company_name:
                with st.spinner("Fetching news articles..."):
                    articles = fetch_news(company_name)
                
                if articles:
                    st.success(f"Found {len(articles)} articles")
                    display_news(articles)
                else:
                    st.info("No news articles found for this company.")

            # Topic Research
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

            # Social Media Articles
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

    # ========================================================================
    # TAB 2: DOMAIN SECURITY
    # ========================================================================
    with tab2:
        col1, col2 = st.columns([1, 1])

        with col1:
            st.subheader("Typosquatting Detection")
            with st.form("typosquatting_form"):
                st.caption("Detect domains similar to yours that may be typosquatting")
                num_suspect_domains = st.number_input("Domains to check", 1, 20, 5)
                check_domain_button = st.form_submit_button("🔍 Scan for Typosquatting", use_container_width=True)

            st.subheader("Domain Information")
            with st.form("whois_form"):
                st.caption("View registration and DNS information")
                check_whois_button = st.form_submit_button("📋 Get Domain Info", use_container_width=True)

            st.subheader("ML Classification")
            with st.form("ml_form"):
                st.caption("Use machine learning to classify domain risk")
                detect_button = st.form_submit_button("🤖 Classify Domain", use_container_width=True)

        with col2:
            # Typosquatting Detection
            if check_domain_button and company_domain:
                with st.spinner("Scanning for typosquatting domains..."):
                    suspect_domains = get_suspect_domains(company_domain, num_suspect_domains)
                
                if suspect_domains:
                    st.success(f"Found {len(suspect_domains)} potential typosquatting domains")
                    display_suspect_domains(suspect_domains)
                    
                    # Show detailed analysis in expanders
                    st.subheader("Detailed Analysis")
                    df = pd.DataFrame(suspect_domains)
                    for i, row in df.iterrows():
                        with st.expander(f"🔍 {row['domain']}", expanded=False):
                            st.info(row['analysis'])
                else:
                    st.info("No typosquatting domains detected.")

            # Domain Information
            if check_whois_button and company_domain:
                whois_info = get_whois(company_domain)
                
                if whois_info:
                    st.subheader("Domain Identity (whois)")
                    st.write(f"**Domain:** {whois_info.get('domain', 'N/A')}")
                    st.write(f"**Registrar:** {whois_info.get('registrar', 'Unknown')}")
                    st.write(f"**Creation date:** {whois_info.get('creation_date', 'Unknown')}")
                    st.write(f"**Expiration date:** {whois_info.get('expiration_date', 'Unknown')}")
                    st.write(f"**Last changed:** {whois_info.get('last_changed', 'Unknown')}")
                    st.write(f"**Status:** {whois_info.get('status', 'Unknown')}")
                    st.write(f"**DNSSEC Enabled:** {whois_info.get('dnssec', False)}")
                    
                    nameservers = whois_info.get('nameservers', [])
                    if nameservers:
                        st.write(f"**Nameservers:** {', '.join(nameservers)}")
                    else:
                        st.write(f"**Nameservers:** None configured")
                else:
                    st.warning("⚠️ Unable to retrieve whois information for this domain")
                
                # DNS Records
                dns_records_info = get_dns_records(company_domain)
                if dns_records_info:
                    st.subheader("DNS Records")
                    st.write(f"**A:** {dns_records_info.get('A', 'None')}")
                    st.write(f"**AAAA:** {dns_records_info.get('AAAA', 'None')}")
                    st.write(f"**TXT:** {dns_records_info.get('TXT', 'None')}")
                    st.write(f"**MX:** {dns_records_info.get('MX', 'None')}")
                    st.write(f"**NS:** {dns_records_info.get('NS', 'None')}")
                    st.write(f"**CNAME:** {dns_records_info.get('CNAME', 'None')}")
                
                # SSL Certificate
                ssl_info = get_ssl_certificate(company_domain)
                if ssl_info and 'error' not in ssl_info:
                    st.subheader("SSL Certificate")
                    st.write(f"**SSL Issuer (CA):** {ssl_info.get('issuer', 'Unavailable')}")
                    st.write(f"**Valid From:** {ssl_info.get('valid_from', 'Unavailable')}")
                    st.write(f"**Valid To:** {ssl_info.get('valid_to', 'Unavailable')}")
                elif ssl_info:
                    st.info(f"ℹ️ SSL: {ssl_info.get('error', 'Not available')}")

            # ML Classification
            if detect_button and company_domain and ml_model:
                with st.spinner("Analyzing domain with ML..."):
                    features = extract_features_from_domain(company_domain)
                    used_features = list(ml_model.feature_names_in_)
                    
                    # Check for missing features
                    missing = [f for f in used_features if f not in features]
                    if missing:
                        st.error(f"⚠️ Missing features: {', '.join(missing)}")
                    else:
                        df = pd.DataFrame([[features[f] for f in used_features]], columns=used_features)
                        prediction = ml_model.predict(df)[0]
                        
                        st.subheader("🤖 ML Classification Result")
                        
                        if prediction == 0:
                            st.success("✅ Domain classified as **Benign**")
                        elif prediction == 1:
                            st.error("⚠️ Domain classified as **Phishing**")
                        else:
                            st.warning(f"❓ Unknown classification: {prediction}")
                        
                        # AI analysis
                        try:
                            html = requests.get(f"http://{company_domain}", timeout=5).text
                        except:
                            html = "Unable to fetch website content"
                        
                        st.subheader("🤖 AI Analysis")
                        with st.spinner("Analyzing with AI..."):
                            ai_result = analyze_domain_ml(html)
                            st.info(ai_result)

    # ========================================================================
    # TAB 3: SOCIAL NETWORKS
    # ========================================================================
    with tab3:
        col1, col2 = st.columns([1, 1])

        with col1:
            st.subheader("Account Detection")
            
            with st.form("social_accounts_form"):
                st.caption("Find and analyze social media accounts related to your brand")
                platform = st.selectbox("Platform", ["Facebook"])
                num_accounts = st.number_input("Accounts to analyze", 1, 20, 10)
                check_button = st.form_submit_button("🔍 Search Accounts", use_container_width=True)
                
                st.info("**Suspicion Score:**\n- 0-39: Low risk\n- 40-69: Medium risk\n- 70-100: High risk")

        with col2:
            if check_button and company_name:
                with st.spinner(f"Searching {platform}..."):
                    if platform.lower() == "facebook":
                        accounts = get_facebook_fake_accounts(company_name, num_accounts)
                    else:
                        all_accounts = search_social_media_accounts(company_name, platform.lower(), num_accounts)
                        accounts = []
                        for acc in all_accounts:
                            score, reasons = calculate_suspicion_score(acc)
                            acc["suspicion_score"] = score
                            acc["suspicion_reasons"] = reasons
                            acc["is_suspicious"] = score >= 40
                            accounts.append(acc)
                
                if accounts:
                    suspicious_count = sum(1 for a in accounts if a.get("is_suspicious", False))
                    
                    st.success(f"✅ Found {len(accounts)} account(s)")
                    
                    if suspicious_count > 0:
                        st.warning(f"⚠️ {suspicious_count} suspicious account(s) detected")
                    else:
                        st.info("ℹ️ No highly suspicious accounts found")
                    
                    # Sort by suspicion score (highest first)
                    accounts.sort(key=lambda x: x.get("suspicion_score", 0), reverse=True)
                    
                    # Display accounts
                    for i, acc in enumerate(accounts, 1):
                        score = acc.get("suspicion_score", 0)
                        is_sus = acc.get("is_suspicious", False)
                        
                        # Determine risk level and icon
                        if score >= 70:
                            icon = "🔴"
                            risk_level = "HIGH RISK"
                        elif score >= 40:
                            icon = "🟡"
                            risk_level = "MEDIUM RISK"
                        else:
                            icon = "🟢"
                            risk_level = "LOW RISK"
                        
                        with st.expander(
                            f"{icon} {acc.get('name', 'Unknown')} - Score: {score}/100 ({risk_level})", 
                            expanded=(score >= 70)
                        ):
                            # Account details
                            st.markdown(f"**Name:** {acc.get('name', 'N/A')}")
                            
                            link = acc.get('link', 'N/A')
                            if link != 'N/A':
                                st.markdown(f"**Link:** [{link}]({link})")
                            
                            st.markdown(f"**Description:** {acc.get('description', 'No description')}")
                            
                            # Additional info
                            if 'created_time' in acc and acc['created_time'] != 'Unknown':
                                st.markdown(f"**Created:** {acc['created_time']}")
                            if 'fans' in acc:
                                st.markdown(f"**Followers:** {acc['fans']:,}")
                            
                            # Suspicion score breakdown
                            st.markdown(f"**Suspicion Score:** {score}/100")
                            
                            # Show reasons if suspicious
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
