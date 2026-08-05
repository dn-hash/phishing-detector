import urllib.request
import json
import sys

# Ensure UTF-8 output if possible, but keep strings ASCII-safe to prevent terminal errors
sys.stdout.reconfigure(encoding='utf-8')

BASE_URL = "http://localhost:5000/api"

def test_health():
    print("Testing /health endpoint...")
    try:
        response = urllib.request.urlopen(f"{BASE_URL}/health")
        data = json.loads(response.read().decode('utf-8'))
        print(f"Health Response: {data}")
        assert data.get('status') == 'ok'
        assert data.get('model_loaded') is True
        print("[SUCCESS] Health test passed!")
    except Exception as e:
        print(f"[ERROR] Health test failed: {str(e).encode('ascii', 'ignore').decode('ascii')}")

def test_analyze(url, expected_level=None):
    print(f"\nTesting /analyze endpoint for URL: {url}...")
    req = urllib.request.Request(
        f"{BASE_URL}/analyze",
        data=json.dumps({"url": url}).encode('utf-8'),
        headers={'Content-Type': 'application/json'},
        method='POST'
    )
    try:
        response = urllib.request.urlopen(req)
        data = json.loads(response.read().decode('utf-8'))
        print(f"Response URL: {data.get('url')}")
        print(f"Response Score: {data.get('score')}")
        print(f"Response Level: {data.get('level')}")
        print(f"Model Confidence: {data.get('model_confidence'):.2%}")
        print("Findings:")
        for f in data.get('findings', []):
            # Print ASCII representations of findings to prevent terminal errors
            icon = f.get('icon', '').encode('ascii', 'ignore').decode('ascii')
            text = f.get('text', '')
            print(f"  [{icon}] {text}")
            
        if expected_level:
            assert data.get('level') == expected_level, f"Expected {expected_level}, got {data.get('level')}"
        print("[SUCCESS] Analyze test passed!")
    except Exception as e:
        print(f"[ERROR] Analyze test failed: {str(e).encode('ascii', 'ignore').decode('ascii')}")

if __name__ == "__main__":
    test_health()
    test_analyze("https://google.com", "safe")
    test_analyze("http://g00gle-secure-login.xyz/verify", "danger")
