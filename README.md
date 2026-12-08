# 🛡️ PhishGuard

**Machine-learning phishing URL detector with a CLI, REST API and web dashboard.**

[![CI](https://github.com/InsightRobin/phishguard/actions/workflows/ci.yml/badge.svg)](https://github.com/InsightRobin/phishguard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![scikit-learn](https://img.shields.io/badge/ML-scikit--learn-orange)
![Flask](https://img.shields.io/badge/web-Flask-black)
![Docker](https://img.shields.io/badge/docker-ready-2496ED)
![License](https://img.shields.io/badge/license-MIT-green)

PhishGuard analyses a URL and predicts whether it is a phishing link. It returns a
**risk score**, a **verdict** (safe / suspicious / phishing) and **human-readable reasons**
such as *"Uses a raw IP address instead of a domain name"*.

It works purely on the URL text (**lexical analysis**), so it **never visits the suspicious
site**. That makes it safe to use, fast (milliseconds per URL) and able to run offline.

![PhishGuard dashboard](docs/screenshot.png)

---

## ✨ Features

- **25 engineered features** per URL: entropy, IP-address hosts, `@` tricks, punycode,
  abused TLDs, brand impersonation, URL shorteners, credential keywords and more
- **Random Forest classifier** (scikit-learn) with accuracy, precision, recall, ROC-AUC and
  feature-importance reporting
- **Explainable results**: a rule engine turns raw features into plain-English reasons
- **Three interfaces**: command line, JSON REST API and a web dashboard
- **Secure by design**: input validation, request size limits, CSP and security headers,
  XSS-safe rendering, and a non-root Docker container
- **30 automated tests** (~90% coverage), linted with Ruff, CI on Python 3.10–3.12 via GitHub Actions
- **Bring your own data**: train on any CSV of labelled URLs, including popular public datasets

## 🧠 How it works

```
            ┌──────────────┐    ┌───────────────────┐    ┌──────────────────┐
  URL  ───▶ │  features.py │──▶ │  Random Forest    │──▶ │  risk score +    │
            │  25 lexical  │    │  (model.py)       │    │  verdict         │
            │  features    │    └───────────────────┘    └──────────────────┘
            │              │    ┌───────────────────┐    ┌──────────────────┐
            │              │──▶ │  rules.py         │──▶ │  "why" reasons   │
            └──────────────┘    └───────────────────┘    └──────────────────┘
```

| Feature group | Examples | Why it matters |
|---|---|---|
| Structure | URL/host/path length, dots, subdomain depth | Phishing URLs are often long and deeply nested |
| Obfuscation | `@` symbol, IP host, punycode, `//` redirect, non-standard port | Hides the real destination |
| Reputation signals | Abused TLDs (`.xyz`, `.tk`...), URL shorteners | Cheap and disposable for attackers |
| Social engineering | Words like `login`, `verify`, `account`; brand outside the real domain | Imitates trusted services |
| Randomness | Shannon entropy of host and URL | Detects auto-generated domains |

| Risk score | Verdict |
|---|---|
| 70–100 | 🔴 phishing |
| 40–69 | 🟠 suspicious |
| 0–39 | 🟢 safe |

## 🚀 Quick start

```bash
git clone https://github.com/InsightRobin/phishguard.git
cd phishguard
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

python -m phishguard train            # trains on the bundled dataset (about 1 second)
python -m phishguard serve            # open http://127.0.0.1:5000
```

### Or with Docker

```bash
docker build -t phishguard .
docker run -p 5000:5000 phishguard
```

## 💻 Command-line usage

```bash
# Check one URL
python -m phishguard check "http://192.168.43.7:8080/paypal/verify.html"

  URL:     http://192.168.43.7:8080/paypal/verify.html
  Verdict: PHISHING  (risk score 100/100)
  Why:
    - [high] Uses a raw IP address instead of a domain name
    - [high] Mentions a well-known brand that isn't the actual domain
    - [medium] Specifies a non-standard port
    - [low] Does not use HTTPS

# Check a file of URLs (one per line)
python -m phishguard batch examples/urls.txt

# JSON output, for scripting or piping into other tools
python -m phishguard check "https://bit.ly/3kQz9Xp" --json
```

`check` exits with code `1` when a URL is classed as phishing, so it can be used in scripts and pipelines.

## 🌐 REST API

| Method | Endpoint | Body | Description |
|---|---|---|---|
| `POST` | `/api/check` | `{"url": "..."}` | Analyse one URL |
| `POST` | `/api/batch` | `{"urls": ["...", "..."]}` | Analyse up to 50 URLs |
| `GET` | `/api/model` | | Model metrics and top features |
| `GET` | `/api/health` | | Health check |

```bash
curl -X POST http://127.0.0.1:5000/api/check \
     -H "Content-Type: application/json" \
     -d '{"url": "http://paypal.com@login-verify.xyz/account"}'
```

```json
{
  "verdict": "phishing",
  "risk_score": 89,
  "reasons": [
    {"severity": "high", "message": "Contains '@', which can hide the real destination"},
    {"severity": "high", "message": "Mentions a well-known brand that isn't the actual domain"}
  ],
  "details": {"host": "login-verify.xyz", "tld": "xyz", "...": "..."}
}
```

## 📊 Training on real-world data

The bundled `data/sample_urls.csv` is a **synthetic dataset** of 4,000 URLs, generated by
`phishguard/dataset.py` to mimic real phishing techniques. It lets the project work
straight after cloning, but scores on it (~99% accuracy) are **higher than you should
expect in the real world**.

For realistic results, train on a public dataset. Any CSV with a URL column and a label
column works. Labels can be `0/1` or text (`benign`, `phishing`, `malicious`, `defacement`...):

```bash
# e.g. the Kaggle "Malicious URLs dataset" (malicious_phish.csv, columns: url,type)
python -m phishguard train --data data/external/malicious_phish.csv --label-col type
```

Good public sources:
- [Malicious URLs dataset (Kaggle)](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset)
- [PhiUSIIL Phishing URL Dataset (UCI)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
- [PhishTank](https://phishtank.org/developer_info.php) (live verified phishing URLs)

Put downloaded files in `data/external/`. That folder is git-ignored, so large datasets aren't committed.

## 🗂️ Project structure

```
phishguard/
├── phishguard/
│   ├── features.py      # URL parsing + 25-feature extraction
│   ├── rules.py         # human-readable risk explanations
│   ├── model.py         # training, evaluation, prediction
│   ├── dataset.py       # synthetic data generator + CSV loader
│   ├── cli.py           # command-line interface
│   ├── app.py           # Flask web app + REST API
│   ├── templates/       # dashboard HTML
│   └── static/          # CSS + JS
├── tests/               # pytest suite (features, model, API, CLI)
├── data/sample_urls.csv # demo dataset
├── examples/urls.txt    # sample URLs for batch mode
├── .github/workflows/   # CI pipeline
├── Dockerfile
└── pyproject.toml
```

## 🧪 Development

```bash
pip install -r requirements-dev.txt
pytest --cov=phishguard      # run tests with coverage
ruff check .                 # lint
```

## ⚠️ Limitations and future work

- Lexical-only analysis can miss phishing pages hosted on legitimate or compromised domains.
- URL shorteners are flagged by design because they hide the destination. Legitimate short links may score high.
- Planned: WHOIS domain-age and certificate features, an HTML content model, a browser
  extension, and comparisons with gradient boosting and neural models.

## ⚖️ Disclaimer

PhishGuard is an educational project and does not replace professional security tools.
Always verify suspicious links through official channels.

## 📄 License

MIT © 2026 Robin Miah
