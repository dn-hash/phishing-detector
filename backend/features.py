import re
from urllib.parse import urlparse

# Keywords commonly found in phishing URLs
SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'sign-in', 'verify', 'verification', 'secure',
    'update', 'confirm', 'account', 'password', 'banking', 'wallet',
    'authenticate', 'validate', 'suspend', 'unusual', 'activity',
    'limited', 'expire', 'urgent', 'immediately', 'click'
]

# Known brand names often targeted
TARGETED_BRANDS = [
    'google', 'facebook', 'apple', 'microsoft', 'amazon', 'paypal',
    'netflix', 'instagram', 'twitter', 'linkedin', 'dropbox', 'adobe',
    'spotify', 'steam', 'chase', 'wellsfargo', 'bankofamerica'
]

# Typosquatting patterns
TYPO_PATTERNS = [
    ('o', '0'), ('l', '1'), ('i', '1'), ('e', '3'), ('a', '4'), ('s', '5'), ('g', '9')
]

# Suspicious TLDs
SUSPICIOUS_TLDS = [
    'xyz', 'top', 'club', 'online', 'site', 'website', 'space',
    'info', 'click', 'link', 'work', 'tk', 'ml', 'ga', 'cf', 'gq'
]

def check_typosquatting(hostname):
    """
    Check if the hostname is attempting typosquatting of a targeted brand.
    Returns (is_detected, details_string)
    """
    hostname = hostname.lower()
    for brand in TARGETED_BRANDS:
        # If it's a real domain for the brand, skip
        is_real = (hostname == f"{brand}.com" or 
                   hostname == f"www.{brand}.com" or 
                   hostname.endswith(f".{brand}.com") or 
                   hostname == f"{brand}.co" or 
                   hostname.endswith(f".{brand}.co"))
        if is_real:
            continue
            
        # Check for typo replacements
        for original, fake in TYPO_PATTERNS:
            typo_version = brand.replace(original, fake)
            if typo_version != brand and typo_version in hostname:
                return 1, f"เลียนแบบ {brand} (พบ: {typo_version})"
                
        # Check if brand is in a subdomain or non-standard place
        if brand in hostname:
            parts = hostname.split('.')
            # check if brand name is in part of subdomain, e.g., google.verify-login.com
            brand_in_sub = any(brand in part for part in parts[:-1])
            if brand_in_sub:
                return 1, f"ใช้ชื่อแบรนด์ '{brand}' ในซับโดเมน"
                
    return 0, None

def extract_features(url):
    """
    Extract descriptive features and their status for logging/returning.
    """
    url = url.strip()
    # Normalize URL scheme
    normalized_url = url.lower()
    if not normalized_url.startswith('http://') and not normalized_url.startswith('https://'):
        normalized_url = 'https://' + normalized_url
        
    try:
        parsed_url = urlparse(normalized_url)
    except Exception:
        # Return fallback features for invalid URL
        return {
            'url': url,
            'is_valid': False,
            'features': {},
            'findings': [{'type': 'negative', 'icon': '❌', 'text': 'URL ไม่ถูกต้อง - ไม่สามารถวิเคราะห์ได้'}]
        }
        
    hostname = parsed_url.hostname or ''
    pathname = parsed_url.path or ''
    query = parsed_url.query or ''
    
    findings = []
    features_dict = {}
    
    # 1. HTTPS Check
    is_https = 1 if parsed_url.scheme == 'https' else 0
    features_dict['is_https'] = is_https
    if is_https:
        findings.append({'type': 'positive', 'icon': '🔒', 'text': 'ใช้ HTTPS - การเชื่อมต่อเข้ารหัส'})
    else:
        findings.append({'type': 'negative', 'icon': '🔓', 'text': 'ไม่ใช้ HTTPS - การเชื่อมต่อไม่ปลอดภัย'})
        
    # 2. IP Address Check
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    ip_present = 1 if re.match(ip_pattern, hostname) else 0
    features_dict['ip_present'] = ip_present
    if ip_present:
        findings.append({'type': 'negative', 'icon': '🔢', 'text': 'ใช้ IP Address แทนชื่อโดเมน - พฤติกรรมน่าสงสัย'})
        
    # 3. TLD Check
    tld = hostname.split('.')[-1] if '.' in hostname else ''
    is_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0
    features_dict['is_suspicious_tld'] = is_suspicious_tld
    if is_suspicious_tld:
        findings.append({'type': 'warning', 'icon': '🌐', 'text': f"ใช้ TLD ที่มีความเสี่ยง (.{tld}) - มักพบในฟิชชิ่ง"})
    elif tld in ['com', 'org', 'net', 'edu', 'gov', 'co', 'io', 'co.th', 'in.th', 'or.th']:
        findings.append({'type': 'positive', 'icon': '✅', 'text': f"ใช้ TLD ที่น่าเชื่อถือ (.{tld})"})
        
    # 4. Subdomains count
    dots_in_hostname = hostname.count('.')
    subdomains = max(0, dots_in_hostname - 1)
    features_dict['subdomain_count'] = subdomains
    if subdomains > 2:
        findings.append({'type': 'warning', 'icon': '📊', 'text': f"มี subdomain มากเกินไป ({subdomains} ระดับ) - อาจใช้ซ่อน domain จริง"})
        
    # 5. URL Length
    url_len = len(url)
    features_dict['url_length'] = url_len
    if url_len > 100:
        findings.append({'type': 'warning', 'icon': '📏', 'text': f"URL ยาวผิดปกติ ({url_len} ตัวอักษร)"})
        
    # 6. Hostname Length
    host_len = len(hostname)
    features_dict['hostname_length'] = host_len
    
    # 7. Suspicious Keywords count
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in normalized_url]
    features_dict['suspicious_keyword_count'] = len(found_keywords)
    if found_keywords:
        findings.append({'type': 'warning', 'icon': '⚠️', 'text': f"พบคำน่าสงสัย: {', '.join(found_keywords)}"})
        
    # 8. Typosquatting Check
    typo_detected, typo_detail = check_typosquatting(hostname)
    features_dict['typosquat_detected'] = typo_detected
    if typo_detected:
        findings.append({'type': 'negative', 'icon': '🎭', 'text': f"Typosquatting: {typo_detail}"})
        
    # 9. Special Characters count in path/query
    special_chars = ['@', '=', '&', '%', '//']
    special_char_count = sum(pathname.count(c) + query.count(c) for c in special_chars)
    features_dict['special_char_count'] = special_char_count
    if special_char_count > 2:
        findings.append({'type': 'warning', 'icon': '🔣', 'text': 'มีตัวอักษรพิเศษมากในเส้นทาง URL'})
        
    # 10. Dash count in hostname
    dash_count_host = hostname.count('-')
    features_dict['dash_count_hostname'] = dash_count_host
    if dash_count_host > 2:
        findings.append({'type': 'warning', 'icon': '➖', 'text': f"มีเครื่องหมาย '-' มากเกินไปในโดเมน ({dash_count_host} ตัว)"})
        
    # 11. Dash count in full URL
    features_dict['dash_count_url'] = url.count('-')
    
    # Check for known safe domains
    safe_domains = [
        'google.com', 'facebook.com', 'microsoft.com', 'apple.com', 'amazon.com',
        'youtube.com', 'github.com', 'twitter.com', 'instagram.com', 'linkedin.com',
        'wikipedia.org', 'stackoverflow.com', 'cloudflare.com', 'line.me', 'lazada.co.th',
        'shopee.co.th', 'scb.co.th', 'kasikornbank.com', 'krungthai.com'
    ]
    is_known_safe = any(hostname == dom or hostname.endswith('.' + dom) for dom in safe_domains)
    features_dict['is_known_safe'] = 1 if is_known_safe else 0
    if is_known_safe:
        # Move safety to top of findings
        findings.insert(0, {'type': 'positive', 'icon': '🏢', 'text': 'เป็นโดเมนจากองค์กรที่รู้จักและน่าเชื่อถือ'})
        
    return {
        'url': normalized_url,
        'is_valid': True,
        'features': features_dict,
        'findings': findings
    }

def get_numerical_features(features_dict):
    """
    Convert features dictionary to a flat numerical list for model prediction.
    Features order:
    1. url_length
    2. hostname_length
    3. ip_present
    4. subdomain_count
    5. dash_count_hostname
    6. suspicious_keyword_count
    7. typosquat_detected
    8. is_https
    9. special_char_count
    10. dash_count_url
    11. is_known_safe
    """
    return [
        features_dict.get('url_length', 0),
        features_dict.get('hostname_length', 0),
        features_dict.get('ip_present', 0),
        features_dict.get('subdomain_count', 0),
        features_dict.get('dash_count_hostname', 0),
        features_dict.get('suspicious_keyword_count', 0),
        features_dict.get('typosquat_detected', 0),
        features_dict.get('is_https', 0),
        features_dict.get('special_char_count', 0),
        features_dict.get('dash_count_url', 0),
        features_dict.get('is_known_safe', 0)
    ]
