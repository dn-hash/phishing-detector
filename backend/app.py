import os
import sys
from flask import Flask, request, jsonify

# Add current directory to path to import features and train_model
backend_dir = os.path.dirname(os.path.abspath(__file__))
if backend_dir not in sys.path:
    sys.path.append(backend_dir)

from features import extract_features, get_numerical_features

app = Flask(__name__)

# Try to use Flask-CORS, fallback to manual CORS headers if not available
try:
    from flask_cors import CORS
    CORS(app)
except ImportError:
    @app.after_request
    def after_request(response):
        response.headers.add('Access-Control-Allow-Origin', '*')
        response.headers.add('Access-Control-Allow-Headers', 'Content-Type,Authorization')
        response.headers.add('Access-Control-Allow-Methods', 'GET,PUT,POST,DELETE,OPTIONS')
        return response

# Global variable for model
model = None
model_path = os.path.join(backend_dir, 'model.joblib')

def load_or_train_model():
    global model
    import joblib
    
    if os.path.exists(model_path):
        try:
            model = joblib.load(model_path)
            print("Model loaded successfully.")
            return
        except Exception as e:
            print(f"Error loading model: {e}. Re-training...")
            
    # Auto-train if model doesn't exist
    try:
        from train_model import train_and_save
        train_and_save()
        model = joblib.load(model_path)
    except Exception as e:
        print(f"Could not train or load model: {e}. Running in heuristic-only mode.")
        model = None

@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'ok',
        'model_loaded': model is not None
    })

@app.route('/api/analyze', methods=['POST'])
def analyze():
    data = request.get_json() or {}
    url = data.get('url', '').strip()
    
    if not url:
        return jsonify({'error': 'URL is required'}), 400
        
    # 1. Extract features using rules
    analysis = extract_features(url)
    
    if not analysis['is_valid']:
        return jsonify({
            'url': url,
            'score': 50,
            'level': 'medium',
            'findings': analysis['findings'],
            'backend_processed': True,
            'model_confidence': 0.5
        })
        
    # 2. Use ML model for risk scoring if loaded
    risk_score = 0
    model_prob = 0.5
    
    if model is not None:
        try:
            numeric_feats = get_numerical_features(analysis['features'])
            # Predict probability of being phishing (class 1)
            model_prob = model.predict_proba([numeric_feats])[0][1]
            
            # Map probability (0.0 to 1.0) to risk score (0 to 100)
            # We can blend this with rule-based heuristics for a robust score
            risk_score = int(model_prob * 100)
            
            # Adjust score using known safe/danger overrides from rules
            if analysis['features'].get('is_known_safe') == 1:
                # Give a discount for known brands but keep it honest
                risk_score = max(0, min(10, risk_score - 30))
            elif risk_score < 40 and (analysis['features'].get('ip_present') == 1 or analysis['features'].get('typosquat_detected') == 1):
                # Ensure suspicious things get flagged even if model is uncertain
                risk_score = 65
                
        except Exception as e:
            print(f"Prediction error: {e}")
            # Fallback to rule-based heuristics score
            risk_score = calculate_heuristic_score(analysis)
    else:
        # Heuristic only scoring
        risk_score = calculate_heuristic_score(analysis)
        
    # Determine risk level
    level = 'safe'
    if risk_score <= 15:
        level = 'safe'
    elif risk_score <= 35:
        level = 'low'
    elif risk_score <= 55:
        level = 'medium'
    elif risk_score <= 75:
        level = 'high'
    else:
        level = 'danger'
        
    # Model confidence represents how confident the model is about its decision
    # If prob is 0.85, confidence is 85%. If prob is 0.05, confidence is 95% (that it's safe).
    model_confidence = model_prob if model_prob >= 0.5 else (1.0 - model_prob)
    
    return jsonify({
        'url': analysis['url'],
        'score': risk_score,
        'level': level,
        'findings': analysis['findings'],
        'backend_processed': True,
        'model_confidence': round(float(model_confidence), 4)
    })

def calculate_heuristic_score(analysis):
    """
    Fallback heuristic scoring if ML model fails.
    """
    feats = analysis['features']
    score = 0
    
    if feats.get('is_https') == 0:
        score += 15
    if feats.get('ip_present') == 1:
        score += 30
    if feats.get('is_suspicious_tld') == 1:
        score += 20
    if feats.get('subdomain_count', 0) > 2:
        score += 15
    if feats.get('url_length', 0) > 100:
        score += 10
    if feats.get('suspicious_keyword_count', 0) > 0:
        score += min(feats.get('suspicious_keyword_count') * 8, 25)
    if feats.get('typosquat_detected') == 1:
        score += 35
    if feats.get('special_char_count', 0) > 2:
        score += 10
    if feats.get('dash_count_hostname', 0) > 2:
        score += 15
        
    if feats.get('is_known_safe') == 1:
        score = max(0, score - 40)
        
    return min(100, max(0, score))

if __name__ == '__main__':
    # Initialize the model
    load_or_train_model()
    # Start flask app
    app.run(host='0.0.0.0', port=5000, debug=True)
