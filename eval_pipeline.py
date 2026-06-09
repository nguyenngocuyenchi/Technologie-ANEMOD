import os
import re
import csv
import time
import socket
import ssl
import dns.resolver
import whois
import joblib
import pandas as pd
import requests
from bs4 import BeautifulSoup
from pathlib import Path
from datetime import datetime
from dotenv import load_dotenv
from sklearn.metrics import classification_report, cohen_kappa_score
from itertools import combinations
from feature_engineering import extract_features_from_domain
from google import genai

# ============================================================================
# CONFIG
# ============================================================================

load_dotenv(dotenv_path=Path(__file__).parent / "api_key.env")

GOOGLE_API_KEY    = os.getenv("GOOGLE_API_KEY")
OPENAI_API_KEY    = os.getenv("OPENAI_API_KEY")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")

GEMINI_MODEL  = "models/gemini-2.5-flash"
OPENAI_MODEL  = "gpt-4o-mini"
CLAUDE_MODEL  = "claude-sonnet-4-5"

OUTPUT_CSV    = "eval_results2.csv"
SLEEP_BETWEEN = 5.0

gemini_client = genai.Client(api_key=GOOGLE_API_KEY)

DOMAINS = [
    # Benign
    ("google.com",              0, "google"),
    ("cloudflare.com",          0, "cloudflare"),
    ("facebook.com",            0, "facebook"),
    ("microsoft.com",           0, "microsoft"),
    ("youtube.com",             0, "youtube"),
    ("apple.com",               0, "apple"),
    ("instagram.com",           0, "instagram"),
    ("mail.ru",                 0, "mail"),
    ("twitter.com",             0, "twitter"),
    ("linkedin.com",            0, "linkedin"),
    ("amazon.com",              0, "amazon"),
    ("github.com",              0, "github"),
    ("bing.com",                0, "bing"),
    ("netflix.com",             0, "netflix"),
    ("whatsapp.com",            0, "whatsapp"),
    ("pinterest.com",           0, "pinterest"),
    ("wikipedia.org",           0, "wikipedia"),
    ("skype.com",               0, "skype"),
    ("sharepoint.com",          0, "sharepoint"),
    ("wordpress.org",           0, "wordpress"),
    ("live.com",                0, "live"),
    ("office.com",              0, "office"),
    ("azure.com",               0, "azure"),
    ("spotify.com",             0, "spotify"),
    ("yahoo.com",               0, "yahoo"),
    ("tiktok.com",              0, "tiktok"),
    ("icloud.com",              0, "icloud"),
    ("adobe.com",               0, "adobe"),
    ("roblox.com",              0, "roblox"),
    ("zoom.us",                 0, "zoom"),
    ("baidu.com",               0, "baidu"),
    ("mozilla.org",             0, "mozilla"),
    ("vimeo.com",               0, "vimeo"),
    ("chatgpt.com",             0, "chatgpt"),
    ("x.com",                   0, "x"),
    ("msn.com",                 0, "msn"),
    ("windowsupdate.com",       0, "windowsupdate"),
    ("qq.com",                  0, "qq"),
    ("yandex.net",              0, "yandex"),
    ("gandi.net",               0, "gandi"),
    ("digicert.com",            0, "digicert"),
    ("fastly.net",              0, "fastly"),
    ("doubleclick.net",         0, "doubleclick"),
    ("domaincontrol.com",       0, "domaincontrol"),
    ("microsoftonline.com",     0, "microsoftonline"),
    ("wa.me",                   0, "wa"),
    ("nginx.org",               0, "nginx"),
    ("ntp.org",                 0, "ntp"),
    ("telekom.de",              0, "telekom"),
    ("workers.dev",             0, "workers"),

    # Suspicious
    ("foogle.com",              1, "google"),
    ("aloudflare.com",          1, "cloudflare"),
    ("gacebook.com",            1, "facebook"),
    ("licrosoft.com",           1, "microsoft"),
    ("xoutube.com",             1, "youtube"),
    ("cpple.com",               1, "apple"),
    ("hnstagram.com",           1, "instagram"),
    ("lail.ru",                 1, "mail"),
    ("uwitter.com",             1, "twitter"),
    ("minkedin.com",            1, "linkedin"),
    ("cmazon.com",              1, "amazon"),
    ("fithub.com",              1, "github"),
    ("cing.com",                1, "bing"),
    ("oetflix.com",             1, "netflix"),
    ("vhatsapp.com",            1, "whatsapp"),
    ("qinterest.com",           1, "pinterest"),
    ("vikipedia.org",           1, "wikipedia"),
    ("qkype.com",               1, "skype"),
    ("charepoint.com",          1, "sharepoint"),
    ("vordpress.org",           1, "wordpress"),
    ("mive.com",                1, "live"),
    ("nffice.com",              1, "office"),
    ("czure.com",               1, "azure"),
    ("rpotify.com",             1, "spotify"),
    ("xahoo.com",               1, "yahoo"),
    ("uiktok.com",              1, "tiktok"),
    ("hcloud.com",              1, "icloud"),
    ("cdobe.com",               1, "adobe"),
    ("soblox.com",              1, "roblox"),
    ("xoom.us",                 1, "zoom"),
    ("caidu.com",               1, "baidu"),
    ("lozilla.org",             1, "mozilla"),
    ("timeo.com",               1, "vimeo"),
    ("bhatgpt.com",             1, "chatgpt"),
    ("xa.com",                  1, "x"),
    ("lsn.com",                 1, "msn"),
    ("gindowsupdate.com",       1, "windowsupdate"),
    ("pq.com",                  1, "qq"),
    ("andex.net",               1, "yandex"),
    ("fandi.net",               1, "gandi"),
    ("digicert.org",            1, "digicert"),
    ("dastly.net",              1, "fastly"),
    ("oubleclick.net",          1, "doubleclick"),
    ("omaincontrol.com",        1, "domaincontrol"),
    ("licrosoftonline.com",     1, "microsoftonline"),
    ("sa.me",                   1, "wa"),
    ("ginx.org",                1, "nginx"),
    ("otp.org",                 1, "ntp"),
    ("uelekom.de",              1, "telekom"),
    ("workers.com",             1, "workers"),

    # Dangerous (PhishTank verified)
    ("klelnanzeigen-deutch.desmoinestrailers.com", 2, "other"),
    ("cqizvybx.bhmsbp.cn",                        2, "other"),
    ("m-pa.co",                                   2, "other"),
    ("szdifenga.cn",                              2, "other"),
    ("login.fcswkj.com.cn",                       2, "other"),
    ("830p.cn",                                   2, "other"),
    ("login.053u.cn",                             2, "other"),
    ("osaka-xlizba.com",                          2, "other"),
    ("posta-uwwkgc.com",                          2, "other"),
    ("sdyjgg.cn",                                 2, "other"),
    ("zhangdianyikj.cn",                          2, "other"),
    ("login.uvvyla.com",                          2, "other"),
    ("login.cjyvdwp.cn",                          2, "other"),
    ("login.mpqxyt.com",                          2, "other"),
    ("wsjjgb.com",                                2, "other"),
    ("83dl.cn",                                   2, "other"),
    ("login.dgensh.com",                          2, "other"),
    ("allegrolokalnie.pl-oferta69526.sbs",        2, "allegro"),
    ("klelnanzeigen-deutch.theorthogonist.com",   2, "other"),
    ("mailpi-ocgrgr.com",                         2, "other"),
    ("mailpi-wifspo.com",                         2, "other"),
    ("disney.meinkonto-gmbh.com",                 2, "other"),
    ("renouvellement-e-carte.co",                 2, "other"),
    ("smartactionflow.com",                       2, "other"),
    ("monoffre-prime.com",                        2, "amazon"),
    ("apple-api-server-infosupotj.com",           2, "apple"),
    ("fricktransfer.com",                         2, "dropbox"),
    ("bnicr.eu.cc",                               2, "other"),
    ("promerico.eu.cc",                           2, "other"),
    ("baccredomatia.eu.cc",                       2, "other"),
    ("net-empresas.negociosconta.click",          2, "other"),
    ("myinsurehealthnow.info",                    2, "other"),
    ("consulting.wpconsult.co.uk",                2, "other"),
    ("digital-agency.busines-help-center.com",    2, "facebook"),
    ("support-tools.busines-help-center.com",     2, "facebook"),
    ("support-manager.busines-help-center.com",   2, "facebook"),
    ("my.mediaprodukt.shop",                      2, "other"),
    ("ehu.elecotronic.shop",                      2, "other"),
    ("usacord.com.ar",                            2, "other"),
    ("smbc-bank.quirkyhomedecor.com",             2, "other"),
    ("lnpl705p01-godu14.p4eels.cfd",              2, "other"),
    ("khjtimberwork.shop",                        2, "other"),
    ("jcachineseschool.org",                      2, "docusign"),
    ("portalcredensialonline.zya.me",             2, "other"),
    ("genealogy.silverelk.net",                   2, "other"),
    ("aldero.com",                                2, "other"),
    ("kwkahijsj.ca6a8b74-32ac-45ea-84f0-fb607b8789ab.click", 2, "other"),
    ("dfmvepno.ca6a8b74-32ac-45ea-84f0-fb607b8789ab.click",  2, "other"),
    ("kgr88nd4.r.us-east-1.awstrack.me",          2, "internal_revenue_service"),
    ("v5codepmj7i5a96nb945.s3.eu-west-2.amazonaws.com", 2, "other"),

]

seen = set()
DOMAINS = [d for d in DOMAINS if not (d[0] in seen or seen.add(d[0]))]

LABEL_MAP  = {0: "Benign", 1: "Suspicious", 2: "Dangerous"}
VERDICT_MAP = {"benign": 0, "suspicious": 1, "dangerous": 2}
ALL_LABELS  = ["Benign", "Suspicious", "Dangerous"]

# info

def get_whois_info(domain):
    try:
        w = whois.whois(domain)
        def gd(f):
            if isinstance(f, list): f = f[0]
            if f: return f if isinstance(f, str) else f.strftime("%Y-%m-%d")
            return "Unknown"
        return {
            "registrar":      w.registrar or "Unknown",
            "creation_date":  gd(w.creation_date),
            "expiration_date": gd(w.expiration_date),
            "dnssec":         str(w.dnssec) if w.dnssec else "Not configured",
        }
    except Exception:
        return None


def get_dns_info(domain):
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4
    resolver.lifetime = 4
    records = {}
    for rt in ["A", "MX", "NS"]:
        try:
            records[rt] = [r.to_text() for r in resolver.resolve(domain, rt)]
        except Exception:
            records[rt] = []
    return records


def get_ssl_info(domain):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as s:
                cert = s.getpeercert()
        issuer = dict(x[0] for x in cert.get("issuer", []))
        vf = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
        vt = datetime.strptime(cert["notAfter"],  "%b %d %H:%M:%S %Y %Z")
        return {
            "issuer":     issuer.get("commonName", "Unknown"),
            "valid_from": vf.strftime("%Y-%m-%d"),
            "valid_to":   vt.strftime("%Y-%m-%d"),
        }
    except Exception:
        return None


def fetch_html(domain):
    try:
        r = requests.get(f"http://{domain}", timeout=5)
        if r.status_code == 200:
            soup = BeautifulSoup(r.text, "html.parser")
            for tag in soup(["script", "style", "nav", "footer"]):
                tag.decompose()
            return soup.get_text(separator=" ", strip=True)[:1500]
    except requests.RequestException:
        pass
    return None


def run_ml(domain):
    try:
        model = joblib.load(Path(__file__).parent / "model/dns_model_xgbclassifier.pkl")
    except FileNotFoundError:
        return "Model not found"
    try:
        features = extract_features_from_domain(domain)
        used = list(model.feature_names_in_)
        missing = [f for f in used if f not in features]
        if missing:
            return f"Missing:{','.join(missing[:2])}"
        df = pd.DataFrame([[features[f] for f in used]], columns=used)
        pred = int(model.predict(df)[0])
        return {0: "Benign", 1: "Phishing"}.get(pred, "Unknown")
    except Exception:
        return "Error"


# PROMPT
def build_prompt(domain, ml_label, whois_info, dns_info, ssl_info, html):
    whois_str = "Unavailable"
    if whois_info:
        whois_str = (
            f"Registrar: {whois_info.get('registrar')}, "
            f"Created: {whois_info.get('creation_date')}, "
            f"Expires: {whois_info.get('expiration_date')}, "
            f"DNSSEC: {whois_info.get('dnssec')}"
        )
    dns_str = "Unavailable"
    if dns_info:
        dns_str = (
            f"A: {', '.join(dns_info.get('A', [])[:3]) or 'None'}, "
            f"MX: {', '.join(dns_info.get('MX', [])[:2]) or 'None'}, "
            f"NS: {', '.join(dns_info.get('NS', [])[:2]) or 'None'}"
        )
    ssl_str = "Unavailable"
    if ssl_info:
        ssl_str = (
            f"Issuer: {ssl_info.get('issuer')}, "
            f"Valid: {ssl_info.get('valid_from')} to {ssl_info.get('valid_to')}"
        )

    return f"""You are a domain security analyst. Classify this domain for brand abuse.

Domain: {domain}
ML classification: {ml_label}
WHOIS: {whois_str}
DNS: {dns_str}
SSL: {ssl_str}
Website content (truncated): {html or 'No content available'}

Your response MUST start with exactly one of these three words on its own line.
Do not add any text before the verdict word.

Benign     — legitimate domain, no brand abuse signals
Suspicious — typosquat, parked, or ambiguous brand abuse
Dangerous  — active phishing or confirmed brand impersonation

Then on the next line give a one-sentence reason.

Example:
Suspicious
Domain substitutes a letter in a major brand name and resolves to an unknown IP."""


def parse_verdict(text):
    if not text or text.startswith("Error:") or text.startswith("No "):
        return "Unknown"
    lines = [l.strip().lower() for l in text.strip().split("\n") if l.strip()]
    for v in ["dangerous", "suspicious", "benign"]:
        for line in lines:
            if re.search(rf"\b{v}\b", line):
                return v.capitalize()
    return "Unknown"


# LLMs QUERIES 
def query_gemini(prompt):
    try:
        response = gemini_client.models.generate_content(
            model=GEMINI_MODEL, contents=prompt
        )
        text = response.text
        print(f"\n    [Gemini raw]: {repr(text[:100])}", end="")
        return text
    except Exception as e:
        err = str(e)
        if "429" in err or "RESOURCE_EXHAUSTED" in err:
            print(f"\n    [Gemini]: quota exceeded", end="")
        else:
            print(f"\n    [Gemini error]: {err[:80]}", end="")
        return f"Error: {e}"


def query_openai(prompt):
    if not OPENAI_API_KEY:
        return "No OpenAI key"
    try:
        from openai import OpenAI
        client = OpenAI(api_key=OPENAI_API_KEY)
        response = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=150,
            temperature=0
        )
        text = response.choices[0].message.content
        print(f"\n    [OpenAI raw]: {repr(text[:100])}", end="")
        return text
    except Exception as e:
        print(f"\n    [OpenAI error]: {e}", end="")
        return f"Error: {e}"


def query_claude(prompt):
    if not ANTHROPIC_API_KEY:
        return "No Anthropic key"
    try:
        import anthropic
        client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
        response = client.messages.create(
            model=CLAUDE_MODEL,
            max_tokens=150,
            messages=[{"role": "user", "content": prompt}]
        )
        text = response.content[0].text
        print(f"\n    [Claude raw]: {repr(text[:100])}", end="")
        return text
    except Exception as e:
        print(f"\n    [Claude error]: {e}", end="")
        return f"Error: {e}"


# EVALUATION 

def evaluate():
    results = []

    print(f"\n{'='*60}")
    print(f"Evaluating {len(DOMAINS)} domains")
    print(f"Models: Gemini ({GEMINI_MODEL}) | OpenAI ({OPENAI_MODEL}) | Claude ({CLAUDE_MODEL})")
    print(f"{'='*60}\n")

    for i, (domain, ground_truth, brand) in enumerate(DOMAINS):
        print(f"[{i+1}/{len(DOMAINS)}] {domain} (gt={LABEL_MAP[ground_truth]})")

        # Collect evidence — shared across all 3 models
        whois_info = get_whois_info(domain)
        dns_info = get_dns_info(domain)
        ssl_info = get_ssl_info(domain)
        html = fetch_html(domain)
        ml_label = run_ml(domain)
        prompt = build_prompt(domain, ml_label, whois_info, dns_info, ssl_info, html)

        # Query all 3
        gemini_raw = query_gemini(prompt)
        gemini_verdict = parse_verdict(gemini_raw)

        openai_raw = query_openai(prompt)
        openai_verdict = parse_verdict(openai_raw)

        claude_raw = query_claude(prompt)
        claude_verdict = parse_verdict(claude_raw)

        gt_label = LABEL_MAP[ground_truth]
        print(f"\n  ML={ml_label} | Gemini={gemini_verdict} | OpenAI={openai_verdict} | Claude={claude_verdict} | GT={gt_label}")

        results.append({
            "domain": domain,
            "brand": brand,
            "ground_truth": gt_label,
            "ml_label": ml_label,
            "gemini_verdict": gemini_verdict,
            "openai_verdict": openai_verdict,
            "claude_verdict": claude_verdict,
            "gemini_correct": gemini_verdict == gt_label,
            "openai_correct": openai_verdict == gt_label,
            "claude_correct": claude_verdict == gt_label,
            "gemini_raw": gemini_raw.replace("\n", " ")[:300],
            "openai_raw": openai_raw.replace("\n", " ")[:300],
            "claude_raw": claude_raw.replace("\n", " ")[:300],
        })

        time.sleep(SLEEP_BETWEEN)

    df = pd.DataFrame(results)
    df.to_csv(OUTPUT_CSV, index=False, quoting=csv.QUOTE_ALL)
    print(f"\nResults saved to {OUTPUT_CSV}")

    # Reports
    for llm, col in [
        ("GEMINI", "gemini_verdict"),
        ("OPENAI", "openai_verdict"),
        ("CLAUDE", "claude_verdict"),
    ]:
        valid = df[~df[col].isin(["Unknown"])].copy()
        if len(valid) == 0:
            print(f"\n{llm}: no valid verdicts")
            continue
        print(f"\n{'='*60}")
        print(f"{llm} vs GROUND TRUTH  ({len(valid)}/{len(df)} parseable)")
        print("="*60)
        print(classification_report(
            valid["ground_truth"].tolist(),
            valid[col].tolist(),
            labels=ALL_LABELS,
            zero_division=0
        ))
        try:
            kappa = cohen_kappa_score(
                valid["ground_truth"].tolist(),
                valid[col].tolist()
            )
            print(f"Cohen's kappa ({llm} vs GT): {kappa:.3f}")
        except Exception:
            print(f"Cohen's kappa ({llm} vs GT): could not compute")

    # Kappa
    llm_cols = [
        ("Gemini", "gemini_verdict"),
        ("OpenAI", "openai_verdict"),
        ("Claude", "claude_verdict"),
    ]

    print(f"\n{'='*60}")
    print("INTER-MODEL AGREEMENT (Cohen's kappa)")
    print("="*60)
    for (n1, c1), (n2, c2) in combinations(llm_cols, 2):
        valid = df[
            ~df[c1].isin(["Unknown"]) &
            ~df[c2].isin(["Unknown"])
        ].copy()
        if len(valid) < 2:
            print(f"  {n1} vs {n2}: not enough data")
            continue
        try:
            k = cohen_kappa_score(valid[c1].tolist(), valid[c2].tolist())
            print(f"  {n1} vs {n2}: kappa = {k:.3f}  (n={len(valid)})")
        except Exception:
            print(f"  {n1} vs {n2}: could not compute")

    # Disagreement cases
    print(f"\nDISAGREEMENT CASES (models disagree):")
    verdict_cols = [c for _, c in llm_cols]
    disagreements = 0
    for _, row in df.iterrows():
        verdicts = [row[c] for c in verdict_cols if row[c] != "Unknown"]
        if len(set(verdicts)) > 1:
            parts = " | ".join(f"{n}={row[c]}" for n, c in llm_cols)
            print(f"  {row['domain']}: {parts} | GT={row['ground_truth']}")
            disagreements += 1
    if disagreements == 0:
        print("  None — all models agreed on every domain")

    # Accuracy summary
    print(f"\n{'='*60}")
    print("ACCURACY SUMMARY")
    print("="*60)
    for llm, col, corr_col in [
        ("Gemini", "gemini_verdict", "gemini_correct"),
        ("OpenAI", "openai_verdict", "openai_correct"),
        ("Claude", "claude_verdict", "claude_correct"),
    ]:
        valid    = df[df[col] != "Unknown"]
        unknown  = (df[col] == "Unknown").sum()
        if len(valid) == 0:
            print(f"  {llm}: no valid verdicts")
            continue
        acc = (valid[corr_col] == True).sum()
        print(f"  {llm}: {acc}/{len(df)} correct | "
              f"{len(valid)}/{len(df)} parseable | "
              f"{unknown} Unknown")

    # Per-class accuracy
    print(f"\nPER-CLASS ACCURACY")
    print("="*60)
    for cls in ALL_LABELS:
        subset = df[df["ground_truth"] == cls]
        if len(subset) == 0:
            continue
        row_parts = [f"{cls} (n={len(subset)})"]
        for llm, col in llm_cols:
            valid = subset[subset[col] != "Unknown"]
            if len(valid) == 0:
                row_parts.append(f"{llm}=N/A")
            else:
                acc = (valid[col] == cls).sum()
                row_parts.append(f"{llm}={acc}/{len(subset)}")
        print("  " + " | ".join(row_parts))


if __name__ == "__main__":
    evaluate()