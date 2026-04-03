"""
PhishX — Phishing Website Detection Tool
Flask backend with URL feature extraction and ML-style scoring
"""

from flask import Flask, render_template, request, jsonify
import re
from urllib.parse import urlparse

app = Flask(__name__)


# ─────────────────────────────────────────────
#  FEATURE EXTRACTION
# ─────────────────────────────────────────────

def extract_features(raw_url: str) -> dict | None:
    """Extract security-relevant features from a URL."""
    url = raw_url.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        if not parsed.netloc:
            return None
    except Exception:
        return None

    hostname  = parsed.netloc
    full_url  = url

    # Remove port from hostname if present
    hostname_clean = hostname.split(":")[0]

    has_ip           = bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", hostname_clean))
    has_https        = parsed.scheme == "https"
    has_at           = "@" in full_url
    url_len          = len(full_url)
    subdomain_parts  = hostname_clean.split(".")
    subdomains       = max(len(subdomain_parts) - 2, 0)
    has_dash         = "-" in hostname_clean
    has_susp_path    = bool(re.search(
        r"login|signin|verify|account|secure|update|confirm|banking|paypal|password",
        full_url, re.IGNORECASE
    ))
    susp_tld_list    = ["xyz", "click", "top", "gq", "tk", "ml", "ga", "cf", "pw", "icu"]
    tld              = subdomain_parts[-1].lower() if subdomain_parts else ""
    has_susp_ext     = tld in susp_tld_list
    has_redirect     = len(re.findall(r"https?://", full_url)) > 1
    has_long_num     = bool(re.search(r"\d{8,}", full_url))
    domain_len       = len(hostname_clean)
    has_brand_spoof  = bool(re.search(
        r"paypa1|g00gle|micros0ft|arnazon|faceb00k|app1e",
        hostname_clean, re.IGNORECASE
    ))
    domain_newish    = has_susp_ext

    return {
        "has_ip":          has_ip,
        "has_https":       has_https,
        "has_at":          has_at,
        "url_len":         url_len,
        "subdomains":      subdomains,
        "has_dash":        has_dash,
        "has_susp_path":   has_susp_path,
        "has_susp_ext":    has_susp_ext,
        "has_redirect":    has_redirect,
        "has_long_num":    has_long_num,
        "domain_len":      domain_len,
        "has_brand_spoof": has_brand_spoof,
        "domain_newish":   domain_newish,
        "hostname":        hostname_clean,
        "tld":             tld,
    }


# ─────────────────────────────────────────────
#  SCORING ENGINE  (ML-style weighted rules)
# ─────────────────────────────────────────────

def score_url(f: dict) -> int:
    """Return a risk score 0–100 based on extracted features."""
    risk = 0
    if f["has_ip"]:          risk += 35
    if not f["has_https"]:   risk += 20
    if f["has_at"]:          risk += 25
    if f["url_len"] > 75:    risk += 10
    if f["url_len"] > 120:   risk += 10
    if f["subdomains"] > 2:  risk += 15
    if f["has_dash"]:        risk += 8
    if f["has_susp_path"]:   risk += 18
    if f["has_susp_ext"]:    risk += 22
    if f["has_redirect"]:    risk += 28
    if f["has_long_num"]:    risk += 8
    if f["domain_len"] > 25: risk += 10
    if f["has_brand_spoof"]: risk += 40
    if f["domain_newish"]:   risk += 15
    return min(risk, 100)


def classify(score: int) -> str:
    """Classify URL as safe / suspicious / phishing."""
    if score >= 55:
        return "phishing"
    if score >= 28:
        return "suspicious"
    return "safe"


# ─────────────────────────────────────────────
#  ROUTES
# ─────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    """Analyze a URL and return JSON results."""
    data    = request.get_json(silent=True) or {}
    raw_url = data.get("url", "").strip()

    if not raw_url:
        return jsonify({"error": "No URL provided"}), 400

    features = extract_features(raw_url)

    if features is None:
        return jsonify({
            "verdict":   "phishing",
            "risk_pct":  88,
            "features":  [],
            "recommendation": "HIGH THREAT: Invalid or malformed URL detected."
        })

    risk_pct = score_url(features)
    verdict  = classify(risk_pct)

    feature_list = [
        {
            "label": "Protocol",
            "value": "HTTPS ✓" if features["has_https"] else "HTTP (insecure)",
            "ok":    features["has_https"]
        },
        {
            "label": "IP in URL",
            "value": "Yes — suspicious" if features["has_ip"] else "No",
            "ok":    not features["has_ip"]
        },
        {
            "label": "URL length",
            "value": f"{features['url_len']} chars",
            "ok":    features["url_len"] <= 75
        },
        {
            "label": "Subdomains",
            "value": str(features["subdomains"]),
            "ok":    features["subdomains"] <= 2
        },
        {
            "label": "@ Symbol",
            "value": "Found — dangerous" if features["has_at"] else "Not found",
            "ok":    not features["has_at"]
        },
        {
            "label": "Redirect chain",
            "value": "Detected" if features["has_redirect"] else "Clean",
            "ok":    not features["has_redirect"]
        },
        {
            "label": "Domain TLD",
            "value": f".{features['tld']}",
            "ok":    not features["has_susp_ext"]
        },
        {
            "label": "Brand spoof",
            "value": "Detected!" if features["has_brand_spoof"] else "None",
            "ok":    not features["has_brand_spoof"]
        },
    ]

    advice = {
        "safe":       "This URL passed all checks. Still exercise caution when entering personal information.",
        "suspicious": "Multiple risk indicators detected. Avoid entering credentials on this site.",
        "phishing":   "HIGH THREAT: Do not visit this site. It exhibits strong phishing characteristics.",
    }

    return jsonify({
        "verdict":        verdict,
        "risk_pct":       risk_pct,
        "features":       feature_list,
        "recommendation": advice[verdict],
    })


# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("🛡️  PhishX running at → http://127.0.0.1:5000")
    app.run(debug=True)
