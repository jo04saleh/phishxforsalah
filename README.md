# 🛡️ PhishX — Phishing Website Detection Tool

> **Graduation Project** — Cybersecurity Department  
> Developed as a final-year graduation project for a Cybersecurity student.

---

## 📌 Overview

**PhishX** is a web-based URL threat intelligence tool that analyzes any link and determines whether it is **Safe**, **Suspicious**, or a **Phishing** attempt — in under one second.

It combines rule-based feature extraction with a weighted scoring engine (ML-style) to inspect multiple security indicators simultaneously, then presents the result through a dark cybersecurity-themed interface inspired by SOC dashboards.

---

## 🎯 Problem Statement

Phishing websites impersonate legitimate platforms (banks, login pages, e-commerce) to steal credentials and sensitive data. Users often cannot distinguish a fake URL from a real one at a glance.

**PhishX solves this by:**
- Automatically extracting security features from any URL
- Scoring those features using a threat model
- Delivering an instant, readable verdict with a full feature breakdown

---

## ✨ Features

- 🔍 **Real-time URL analysis** — paste any link, get results instantly
- 📊 **Threat scoring** — 0–100% risk score based on 14 extracted features
- 🧠 **ML-style classifier** — weighted rule engine modeled after phishing detection research
- 🛡️ **3-level verdict** — Safe / Suspicious / Phishing
- 📋 **Feature breakdown** — detailed card for each analyzed indicator
- 🎨 **Dark cyber theme** — professional SOC-style interface
- ⚡ **Animated scan** — progress bar with step-by-step feedback
- 🔌 **REST API** — `/analyze` endpoint returns clean JSON for integration

---

## 🧪 Detection Factors

| Feature | Description | Risk Weight |
|---|---|---|
| IP Address in URL | Using raw IP instead of domain | +35 |
| Missing HTTPS | HTTP protocol (no encryption) | +20 |
| `@` Symbol in URL | Redirects browser to real target | +25 |
| URL Length > 75 chars | Unusually long URLs hide destination | +10 |
| URL Length > 120 chars | Extreme length is a strong indicator | +10 |
| Excessive Subdomains | More than 2 subdomains | +15 |
| Hyphen in Domain | Common in spoofed domains | +8 |
| Suspicious Keywords | login, verify, secure, banking... | +18 |
| Suspicious TLD | .xyz, .click, .tk, .gq, .top... | +22 |
| Multiple Redirects | More than one `http://` in URL | +28 |
| Long Number Sequence | 8+ digits often encode tracking | +8 |
| Long Domain Name | Over 25 characters | +10 |
| Brand Spoofing | paypa1, g00gle, micros0ft... | +40 |
| Suspicious Domain Age | Newish/unknown TLD pattern | +15 |

**Score → Verdict:**
- `0–27` → 🟢 **Safe**
- `28–54` → 🟡 **Suspicious**
- `55–100` → 🔴 **Phishing**

---

## 🗂️ Project Structure

```
phishx/
│
├── app.py                  # Flask application + feature extraction + scoring engine
├── requirements.txt        # Python dependencies
│
└── templates/
    └── index.html          # Frontend UI (dark cyber theme)
```

---

## ⚙️ Installation & Setup

### Prerequisites
- Python 3.10 or newer
- pip (comes with Python)

### Steps

**1. Clone or download the project**
```bash
git clone https://github.com/your-username/phishx.git
cd phishx
```

**2. Install dependencies**
```bash
pip install -r requirements.txt
```

**3. Run the application**
```bash
python app.py
```

**4. Open in browser**
```
http://127.0.0.1:5000
```

---

## 🔌 API Reference

PhishX exposes a REST endpoint for programmatic URL scanning.

### `POST /analyze`

**Request**
```http
POST /analyze
Content-Type: application/json

{
  "url": "http://paypa1-secure-login.xyz/account"
}
```

**Response**
```json
{
  "verdict": "phishing",
  "risk_pct": 82,
  "recommendation": "HIGH THREAT: Do not visit this site. It exhibits strong phishing characteristics.",
  "features": [
    { "label": "Protocol",       "value": "HTTP (insecure)", "ok": false },
    { "label": "IP in URL",      "value": "No",              "ok": true  },
    { "label": "Brand spoof",    "value": "Detected!",       "ok": false },
    { "label": "Domain TLD",     "value": ".xyz",            "ok": false }
  ]
}
```

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3, Flask |
| URL Parsing | `urllib.parse` (standard library) |
| Pattern Matching | `re` (standard library) |
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Fonts | Google Fonts — Orbitron, Rajdhani, Share Tech Mono |
| Theme | Dark Cyber / SOC Dashboard aesthetic |

---

## 📸 UI Preview

The interface follows a **Dark Cyber Security** design language:

| Color | Role |
|---|---|
| `#060b14` | Background |
| `#22c55e` | Safe / Success (green) |
| `#ef4444` | Phishing / Danger (red) |
| `#f59e0b` | Suspicious / Warning (amber) |
| `#3b82f6` | Info / Accent (blue) |

---

## 🔭 Future Improvements

- [ ] Integrate real WHOIS API for domain age verification
- [ ] Add Scikit-learn ML model trained on Kaggle phishing dataset
- [ ] BeautifulSoup page content analysis (form detection, hidden iframes)
- [ ] URL reputation lookup via VirusTotal API
- [ ] Database logging for scan history
- [ ] User dashboard with analytics

---

## 📚 References

| Resource | Link |
|---|---|
| Python | https://www.python.org/about/ |
| Flask | https://flask.palletsprojects.com |
| Scikit-learn | https://scikit-learn.org/stable/ |
| WHOIS Protocol | https://www.cloudflare.com/learning/dns/glossary/whois/ |
| Phishing Dataset | https://www.kaggle.com/datasets/akashkr/phishing-website-dataset |

---

## ⚠️ Disclaimer

This tool is built for **educational purposes** as part of a Cybersecurity graduation project. It does not replace professional threat intelligence platforms. Always use caution when visiting unknown URLs.

---

## 👨‍💻 Author

**Cybersecurity Graduation Project — 2025**  
Built with ❤️ for the Cybersecurity Department
