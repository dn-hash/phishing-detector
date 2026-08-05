import os
import joblib
from sklearn.ensemble import RandomForestClassifier
from features import extract_features, get_numerical_features

# Safe brand domains
SAFE_DOMAINS = [
    "google.com", "facebook.com", "microsoft.com", "apple.com", "amazon.com",
    "youtube.com", "github.com", "twitter.com", "instagram.com", "linkedin.com",
    "wikipedia.org", "stackoverflow.com", "cloudflare.com", "line.me", "lazada.co.th",
    "shopee.co.th", "scb.co.th", "kasikornbank.com", "krungthai.com", "bangkokbank.com",
    "yahoo.com", "netflix.com", "paypal.com", "spotify.com", "dropbox.com",
    "adobe.com", "zoom.us", "medium.com", "slack.com", "trello.com"
]

# Paths for safe sites
SAFE_PATHS = [
    "", "/", "/about", "/contact", "/terms", "/privacy", "/help", "/docs", 
    "/blog/news/2026", "/settings/profile", "/dashboard/home"
]

# Phishing generator properties
PHISHING_KEYWORDS = ["login", "verify", "secure", "update", "bank", "wallet", "suspend", "confirm", "account"]
TYPO_BRANDS = ["g00gle", "faceb00k", "app1e", "micr0soft", "paypa1", "netf1ix", "chase-bank", "wellsfarg0"]
SUSPICIOUS_TLDS = ["xyz", "top", "online", "site", "click", "link", "ga", "cf", "gq"]

def generate_dataset():
    X = []
    y = []
    
    # 1. Generate Safe URLs (label: 0)
    for domain in SAFE_DOMAINS:
        for path in SAFE_PATHS[:5]: # Use subset to avoid massive combinations
            url = f"https://{domain}{path}"
            feat_res = extract_features(url)
            if feat_res['is_valid']:
                numeric_feats = get_numerical_features(feat_res['features'])
                X.append(numeric_feats)
                y.append(0) # 0 means Safe
                
            # subdomains (e.g. support.google.com)
            url_sub = f"https://support.{domain}{path}"
            feat_res = extract_features(url_sub)
            if feat_res['is_valid']:
                numeric_feats = get_numerical_features(feat_res['features'])
                X.append(numeric_feats)
                y.append(0)
                
    # 2. Generate Phishing URLs (label: 1)
    # Typo brand phishing
    for brand in TYPO_BRANDS:
        for kw in PHISHING_KEYWORDS[:3]:
            for tld in SUSPICIOUS_TLDS[:4]:
                # e.g., http://g00gle-secure-login.xyz/verify
                url1 = f"http://{brand}-{kw}.{tld}/verify"
                # e.g., https://login.g00gle.com.xyz/
                url2 = f"https://{kw}.{brand}.com.{tld}/"
                
                for url in [url1, url2]:
                    feat_res = extract_features(url)
                    if feat_res['is_valid']:
                        numeric_feats = get_numerical_features(feat_res['features'])
                        X.append(numeric_feats)
                        y.append(1) # 1 means Phishing

    # Keyword abuse in domain
    for kw in PHISHING_KEYWORDS:
        for tld in SUSPICIOUS_TLDS:
            url = f"http://verify-your-account-{kw}.{tld}/login-now"
            feat_res = extract_features(url)
            if feat_res['is_valid']:
                X.append(get_numerical_features(feat_res['features']))
                y.append(1)

    # IP Address phishing
    ip_addresses = ["192.168.1.105", "104.244.42.1", "172.217.16.14", "8.8.8.8"]
    for ip in ip_addresses:
        url = f"http://{ip}/paypal/signin.php?email=test"
        feat_res = extract_features(url)
        if feat_res['is_valid']:
            X.append(get_numerical_features(feat_res['features']))
            y.append(1)
            
    return X, y

def train_and_save():
    print("Generating training dataset...")
    X, y = generate_dataset()
    print(f"Generated {len(X)} samples (Phishing ratio: {sum(y)/len(X):.2%}).")
    
    # Train Random Forest Classifier
    print("Training Random Forest Classifier...")
    model = RandomForestClassifier(n_estimators=100, random_state=42, max_depth=8)
    model.fit(X, y)
    
    # Save the model to disk
    backend_dir = os.path.dirname(os.path.abspath(__file__))
    model_path = os.path.join(backend_dir, 'model.joblib')
    
    joblib.dump(model, model_path)
    print(f"Model saved successfully to {model_path}")
    
    # Test on a few examples
    test_urls = [
        "https://google.com",
        "http://g00gle-secure-verify.com/login",
        "https://github.com/settings/profile",
        "http://192.168.1.50/paypal/login"
    ]
    print("\nTesting trained model:")
    for url in test_urls:
        res = extract_features(url)
        feats = get_numerical_features(res['features'])
        prob = model.predict_proba([feats])[0][1] # Probability of being phishing
        pred = model.predict([feats])[0]
        label = "PHISHING" if pred == 1 else "SAFE"
        print(f"URL: {url} -> Pred: {label} (Phishing Prob: {prob:.2%})")

if __name__ == "__main__":
    train_and_save()
