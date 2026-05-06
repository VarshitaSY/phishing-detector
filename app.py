from flask import Flask, render_template, request
import re

app = Flask(__name__)

# Feature extraction
def extract_features(url):
    features = []

    features.append(len(url))  # length
    features.append(1 if "@" in url else 0)  # @ symbol
    features.append(1 if "https" in url else 0)  # https
    features.append(url.count("."))  # dots

    ip_pattern = r'(\d{1,3}\.){3}\d{1,3}'
    features.append(1 if re.search(ip_pattern, url) else 0)  # IP

    suspicious_words = ["login", "verify", "bank", "secure", "account"]
    features.append(1 if any(word in url.lower() for word in suspicious_words) else 0)

    return features


# Rule-based detection
def check_phishing(features):
    score = 0
    reasons = []

    if features[0] > 75:
        score += 1
        reasons.append("URL is too long")

    if features[1] == 1:
        score += 1
        reasons.append("Contains @ symbol")

    if features[2] == 0:
        score += 1
        reasons.append("Does not use HTTPS")

    if features[4] == 1:
        score += 2
        reasons.append("Contains IP address")

    if features[5] == 1:
        score += 1
        reasons.append("Contains suspicious words")

    result = "⚠️ Phishing Website" if score >= 3 else "✅ Safe Website"

    return result, reasons

@app.route("/", methods=["GET", "POST"])
def home():
    result = ""
    reasons = []   # ✅ ADD THIS LINE

    if request.method == "POST":
        url = request.form["url"]
        features = extract_features(url)
        result, reasons = check_phishing(features)

    return render_template("index.html", result=result, reasons=reasons)

if __name__ == "__main__":
   app.run(host="0.0.0.0", port=10000)