import re
import math
import urllib.parse
from collections import Counter
import numpy as np
import pandas as pd
import tldextract

# List of highly targeted popular brands for typosquatting / brand spoofing detection
TARGET_BRANDS = [
    "google", "paypal", "microsoft", "microsoftonline", "apple", "amazon", "facebook", "netflix",
    "instagram", "twitter", "chase", "bankofamerica", "wellsfargo", "citibank",
    "binance", "coinbase", "metamask", "outlook", "yahoo", "dropbox", "adobe",
    "ebay", "whatsapp", "linkedin", "tiktok", "telegram", "roblox", "steampowered", "chatgpt", "openai",
    "hdfcbank", "icicibank", "sbi", "axisbank", "kotak", "hsbc", "barclays", "capitalone", "societegenerale", "jpinfotech"
]
TARGET_BRANDS_SET = set(TARGET_BRANDS)



# Verified Multi-Tenant Cloud & Web Application Deployment Platforms
CLOUD_DEPLOYMENT_PLATFORMS = {
    "vercel.app", "netlify.app", "onrender.com", "up.railway.app", "github.io",
    "pages.dev", "hf.space", "firebaseapp.com", "web.app", "azurewebsites.net",
    "herokuapp.com", "replit.dev", "s3.amazonaws.com", "storage.googleapis.com",
    "surge.sh", "fly.dev", "render.com", "glitch.me"
}

# High-risk / abuse-prone TLDs commonly seen in phishing campaigns
SUSPICIOUS_TLDS = {
    "xyz", "top", "work", "buzz", "click", "fit", "country", "gq", "tk", "ml",
    "cf", "ga", "loan", "men", "club", "rest", "bar", "icu", "party", "pro", "info",
    "racing", "accountant", "review", "download", "science", "stream", "cricket",
    "space", "online", "trade", "store", "website", "press", "vip", "uno", "site", "host"
}


# Known URL shortener domains
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bit.do", "cutt.ly", "shorte.st", "trib.al", "rb.gy", "tiny.cc",
    "rebrand.ly", "bl.ink", "hyperurl.co", "shorturl.at", "soo.gd"
}

# Sensitive security & financial keywords
SENSITIVE_KEYWORDS = [
    "login", "signin", "verify", "verification", "account", "update", "security",
    "banking", "secure", "confirm", "auth", "authenticate", "wallet", "crypto",
    "recover", "recovery", "password", "credential", "suspend", "billing", "support",
    "payment", "validation", "service", "appleid", "webscr", "unlock", "alert"
]

# Pre-compiled regex patterns for speed
IP_REGEX = re.compile(r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$')
HEX_REGEX = re.compile(r'%[0-9a-fA-F]{2}')
HEX_HOST_REGEX = re.compile(r'0x[0-9a-fA-F]+')
SPLIT_REGEX = re.compile(r'[\.\-\_]')

# Pre-compute brand length lookup
BRAND_LEN_MAP = {b: len(b) for b in TARGET_BRANDS}

def calculate_shannon_entropy(text: str) -> float:
    """
    Computes Shannon Entropy of a string: H(X) = -sum(p(x) * log2(p(x)))
    Higher entropy indicates random/obfuscated generation (e.g. DGA, hex-encoding).
    """
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)

def levenshtein_distance(s1: str, s2: str) -> int:
    """Computes Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def normalize_homoglyphs(text: str) -> str:
    """Normalizes common visual character substitutions used by attackers."""
    substitutions = {
        '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's',
        '7': 't', '8': 'b', '@': 'a', '$': 's', 'vv': 'w', 'rn': 'm'
    }
    normalized = text.lower()
    for char, replacement in substitutions.items():
        normalized = normalized.replace(char, replacement)
    return normalized

# Institutional Top-Level Domains with regulatory trust
TRUSTED_APEX_DOMAINS = set()


def check_trusted_domain(hostname: str) -> int:
    """
    Evaluates inherent Public Suffix trust (such as .edu, .gov, .mil, .int, .bank.in, .bank).
    Does NOT use any hardcoded domain whitelists.
    """
    if not hostname:
        return 0
    h = hostname.lower().strip()
    
    ext = tldextract.extract(h)
    suffix = ext.suffix.lower() if ext.suffix else ""

    # Public institutional TLDs with strict domain registration controls
    if suffix in {"edu", "gov", "mil", "ac.uk", "int", "gov.in", "edu.in", "gov.uk", "bank.in", "bank", "fin.ec"}:
        return 1

    return 0



def detect_typosquatting(domain: str) -> tuple[int, float]:
    """
    Detects brand typosquatting, visual homoglyphs, and lookalike domains.
    Returns: (is_typosquatted: int, risk_score: float)
    """
    if not domain:
        return 0, 0.0
        
    domain_lower = domain.lower()
    
    # If the domain is an authentic trusted domain, bypass typosquatting checks
    if check_trusted_domain(domain_lower):
        return 0, 0.0

    ext = tldextract.extract(domain_lower)
    subdomain = ext.subdomain.lower()
    registered_domain = (ext.top_domain_under_public_suffix or ext.domain or domain_lower).lower()

    
    norm_domain = normalize_homoglyphs(domain_lower)
    
    tokens = [t for t in SPLIT_REGEX.split(domain_lower) if len(t) >= 3]
    norm_tokens = [t for t in SPLIT_REGEX.split(norm_domain) if len(t) >= 3]
    
    # 1. Direct Homoglyph Check
    for token, orig_token in zip(norm_tokens, tokens):
        if token in TARGET_BRANDS_SET and orig_token not in TARGET_BRANDS_SET:
            return 1, 0.95
            
    # 2. Levenshtein Edit Distance Check against Brands
    for brand in TARGET_BRANDS:
        b_len = BRAND_LEN_MAP[brand]
        for token in tokens:
            if token in TARGET_BRANDS_SET or ext.domain in TARGET_BRANDS_SET or ext.domain == brand or registered_domain.startswith(brand):
                continue
            t_len = len(token)
            if abs(t_len - b_len) <= 2:
                dist = levenshtein_distance(token, brand)
                if dist == 1:
                    return 1, 0.90
                elif dist == 2 and b_len >= 6:
                    return 1, 0.70

                    
    # 3. Brand presence in multi-tenant cloud subdomain (e.g., 'chase-security.vercel.app')
    for brand in TARGET_BRANDS:
        if brand in domain_lower and not check_trusted_domain(domain_lower):
            # If domain is a multi-tenant cloud platform, check if subdomain contains targeted brand
            if registered_domain in CLOUD_DEPLOYMENT_PLATFORMS:
                if brand in subdomain:
                    return 1, 0.95
            else:
                # If domain contains brand AND hyphens/security keywords (e.g. chase-security-update.com, societegeneraleinfo.com), flag typosquatting
                if brand in ext.domain and ("-" in ext.domain or any(kw in ext.domain for kw in ["security", "verify", "update", "auth", "login", "info", "portal", "alert", "system", "service", "account", "billing", "support", "firewall"])):
                    if ext.domain != brand and not ext.domain.endswith("online") and not ext.domain.endswith("bank"):
                        return 1, 0.85


                    
    return 0, 0.0

def extract_url_features(url: str) -> dict:
    """
    Extracts 35 multi-level features from a given URL with Public Suffix & Cloud Host Awareness.
    """
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url
        
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        parsed = urllib.parse.urlparse("http://invalid-url-format.com")
        
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path
    query = parsed.query
    
    # Strip port if present
    if ":" in netloc and not IP_REGEX.match(netloc):
        host = netloc.split(":")[0]
        port_present = 1
    else:
        host = netloc
        port_present = 1 if ":" in netloc else 0

    # --- Public Suffix & Cloud Platform Extraction ---
    ext = tldextract.extract(host)
    registered_domain = (ext.top_domain_under_public_suffix or ext.domain or host).lower()
    subdomain_str = ext.subdomain.lower() if ext.subdomain else ""
    tld = ext.suffix.lower() if ext.suffix else ""
    is_cloud_platform = 1 if registered_domain in CLOUD_DEPLOYMENT_PLATFORMS else 0

        
    # --- 1. Lexical & Length Metrics ---
    url_len = len(url)
    domain_len = len(host)
    path_len = len(path)
    query_len = len(query)
    
    # --- 2. Character Frequencies ---
    count_dots = url.count(".")
    count_hyphens = url.count("-")
    count_underscores = url.count("_")
    count_slashes = url.count("/")
    count_question = url.count("?")
    count_equals = url.count("=")
    count_at = url.count("@")
    count_ampersand = url.count("&")
    count_percent = url.count("%")
    count_digits = sum(c.isdigit() for c in url)
    
    # --- 3. Domain Metrics ---
    subdomains = host.split(".")
    count_subdomains = max(0, len(subdomains) - 2) if len(subdomains) >= 2 else 0
    
    digit_ratio_url = round(count_digits / max(1, url_len), 4)
    digit_ratio_domain = round(sum(c.isdigit() for c in host) / max(1, domain_len), 4)
    
    special_chars = sum(url.count(c) for c in [".", "-", "_", "/", "?", "=", "@", "&", "%", ";", "~"])
    special_char_ratio = round(special_chars / max(1, url_len), 4)
    
    # --- 4. Information Entropy ---
    url_entropy = calculate_shannon_entropy(url)
    domain_entropy = calculate_shannon_entropy(host)
    path_entropy = calculate_shannon_entropy(path)
    
    # --- 5. Security Red Flags & Heuristics ---
    has_ip = 1 if IP_REGEX.match(host) or HEX_HOST_REGEX.match(host) else 0
    is_https = 1 if scheme == "https" else 0
    is_shortened = 1 if host in SHORTENER_DOMAINS else 0
    has_double_slash_path = 1 if "//" in path else 0
    has_hex = 1 if HEX_REGEX.search(url) else 0
    has_non_ascii = 1 if any(ord(c) > 127 for c in url) else 0
    is_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0
    is_trusted_domain = check_trusted_domain(host)
    
    # --- 6. Semantic Keyword & Brand Analysis ---
    url_lower = url.lower()
    keyword_count = sum(1 for kw in SENSITIVE_KEYWORDS if kw in url_lower)
    
    # Check brand presence in subdomain vs path (only if host is not the authentic brand domain)
    brand_in_sub = 0
    brand_in_path = 0
    if not is_trusted_domain:
        for brand in TARGET_BRANDS:
            if brand in subdomain_str and ext.domain != brand and not registered_domain.startswith(brand):
                brand_in_sub = 1
            if brand in path.lower() and ext.domain != brand and not registered_domain.startswith(brand):
                brand_in_path = 1

            
    # --- 7. Typosquatting Analysis ---
    typo_flag, typo_risk = detect_typosquatting(host)
    
    return {
        "url_length": url_len,
        "domain_length": domain_len,
        "path_length": path_len,
        "query_length": query_len,
        "count_dots": count_dots,
        "count_hyphens": count_hyphens,
        "count_underscores": count_underscores,
        "count_slashes": count_slashes,
        "count_question": count_question,
        "count_equals": count_equals,
        "count_at": count_at,
        "count_ampersand": count_ampersand,
        "count_percent": count_percent,
        "count_digits": count_digits,
        "count_subdomains": count_subdomains,
        "digit_ratio_url": digit_ratio_url,
        "digit_ratio_domain": digit_ratio_domain,
        "special_char_ratio": special_char_ratio,
        "url_entropy": url_entropy,
        "domain_entropy": domain_entropy,
        "path_entropy": path_entropy,
        "has_ip_address": has_ip,
        "is_https": is_https,
        "is_shortened": is_shortened,
        "has_double_slash_path": has_double_slash_path,
        "has_hex_encoding": has_hex,
        "has_non_ascii": has_non_ascii,
        "has_custom_port": port_present,
        "is_suspicious_tld": is_suspicious_tld,
        "is_trusted_domain": is_trusted_domain,
        "is_cloud_platform": is_cloud_platform,
        "sensitive_keyword_count": keyword_count,
        "brand_in_subdomain": brand_in_sub,
        "brand_in_path": brand_in_path,
        "typosquatting_detected": typo_flag,
        "typosquatting_risk_score": typo_risk
    }

def extract_features_df(urls: list | pd.Series) -> pd.DataFrame:
    """Extracts features for a batch/list of URLs and returns a pandas DataFrame."""
    records = []
    for u in urls:
        f = extract_url_features(str(u))
        # Ensure only the 35 original ML feature keys are passed to DataFrame for model compatibility
        if "is_cloud_platform" in f:
            f_copy = dict(f)
            del f_copy["is_cloud_platform"]
            records.append(f_copy)
        else:
            records.append(f)
    return pd.DataFrame(records)
