# 🛡️ PhishShield-AI

**Next-Gen AI-Powered Phishing Detection System: multi-model machine learning, real-time web app, quishing (QR-code phishing) defense and explainable AI.**

PhishShield-AI is a phishing detection system trained on a composite benchmark built from **4 Kaggle cybersecurity datasets**. It runs as an interactive Jupyter Notebook and as a real-time Flask web application that scans URLs, batches of URLs and QR codes, and returns a verdict from several models at once.

[**📦 Source Code**](https://github.com/ushak7540-sys/PhishShield-AI)

---

## 📌 Table of Contents

- [Overview](#-overview)
- [What the Project Solves](#-what-the-project-solves)
- [Features](#-features)
- [Datasets Used](#-datasets-used)
- [Technology Stack](#-technology-stack)
- [How It Works](#-how-it-works)
- [Project Structure](#-project-structure)
- [Getting Started](#-getting-started)
- [Model Benchmark Results](#-model-benchmark-results)
- [API Reference](#-api-reference)
- [Future Enhancements](#-future-enhancements)
- [Security Notes](#-security-notes)
- [Author](#-author)

## 🌐 Overview

Phishing attacks trick people into opening fake websites that steal passwords and money. **Quishing** is the same attack hidden inside a QR code, which people cannot read before scanning. PhishShield-AI checks both.

It is available in two forms:

- **Web application (`app.py`):** a dark-mode security dashboard at `http://127.0.0.1:5000` with live URL scanning, batch scanning, QR-code scanning and API documentation.
- **Jupyter Notebook (`Phishing_Detection_System.ipynb`):** the full workflow, from data to models to results.

## 🎯 What the Project Solves

1. Detects phishing links before the user opens them.
2. Covers QR-code phishing, which most URL checkers ignore.
3. Combines several models so one weak model does not decide the result.
4. Adds live network checks (DNS, SSL certificate) on top of the model score.
5. Lets teams scan many URLs at once and export a report.

## ✨ Features

### 1. 🖥️ Real-Time Web Application

- Dark-mode cybersecurity dashboard.
- Instant URL scanning with a breakdown of what each model decided, a threat gauge and quick-test buttons.
- Landing, login and registration pages, plus an admin charts page.

### 2. 🌐 Live Network and Cryptographic Checks (`src/network_checker.py`)

- Live DNS resolution and private IP (RFC1918) detection.
- SSL/TLS certificate handshake check, which catches self-signed or invalid certificates.
- Network round-trip time and redirection chain tracking.

### 3. 📱 Quishing / QR-Code Phishing Defense (`/quishing`)

- Decodes QR codes in the browser (`jsQR`) and inspects the URL hidden inside.
- Works on QR images and on screenshots from emails.

### 4. 📦 Bulk and Batch URL Scanning (`/batch`)

- Scans up to 100 URLs at once.
- Groups the results by threat level.
- One-click CSV threat report export.

### 5. 🔤 Entropy and Typosquatting Heuristics

- Shannon entropy to catch randomly generated and obfuscated strings:

  $H(X) = -\sum p(x) \log_2 p(x)$

- Levenshtein distance against 27 top brands.
- Lookalike character detection (`0` for `o`, `1` for `l`, `rn` for `m`).

### 6. 🔌 Developer REST API (`/api-docs`)

- `POST /api/predict` for a single URL.
- `POST /api/batch-predict` for email gateways, proxies and SIEM pipelines.

## 📚 Datasets Used

The benchmark combines 4 Kaggle datasets into 25,000 balanced URLs (`data/kaggle_phishing_benchmark.csv`):

| # | Dataset | What it added |
| - | ------- | ------------- |
| 1 | [PhiUSIIL Phishing URL Dataset](https://www.kaggle.com/datasets/taruntiwarihp/phiusiil-phishing-url-dataset) | URL structure, entropy variations and modern zero-day attack patterns |
| 2 | [Malicious and Benign URLs Dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) | 651k+ benign and malicious URLs, popular site URLs and brand lookalikes |
| 3 | [Phishing Site URLs Dataset](https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls) | Verified phishing links from PhishTank and OpenPhish feeds |
| 4 | [Web Page Phishing Detection Dataset](https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset) | Sensitive keyword counts, unusual ports and protocol tricks |

## 🧰 Technology Stack

| Layer | Technologies |
| ----- | ------------ |
| Language | Python |
| Web framework | Flask |
| Machine learning | scikit-learn, XGBoost, LightGBM, CatBoost |
| Models | Random Forest, XGBoost, LightGBM, CatBoost, MLP, Stacking meta-ensemble |
| QR decoding | jsQR (in the browser) |
| Frontend | HTML, CSS, JavaScript |
| Database | `database.py` |
| Notebook | Jupyter |

## ⚙️ How It Works

```
 URL  /  QR code
       │
       ▼
 QR decoder (quishing only)
       │
       ▼
 34-feature extraction  ──►  Live DNS / SSL checks
       │
       ▼
 StandardScaler
       │
       ▼
 Random Forest · XGBoost · LightGBM · CatBoost · MLP
       │
       ▼
 Stacking meta-ensemble
       │
       ▼
 Verdict + threat gauge
```

## 📁 Project Structure

```
PhishShield-AI/
│
├── app.py                              # Flask web app and REST API
├── Phishing_Detection_System.ipynb     # Executed Jupyter Notebook
├── requirements.txt
├── README.md
│
├── data/
│   └── kaggle_phishing_benchmark.csv   # 25,000 balanced benchmark URLs
│
├── models/
│   ├── benchmark_results.csv
│   ├── extracted_features.csv          # Precomputed 34-feature matrix
│   ├── feature_names.pkl
│   ├── scaler.pkl
│   ├── random_forest.pkl
│   ├── xgboost.pkl
│   ├── lightgbm.pkl
│   ├── catboost.pkl
│   ├── multi_layer_perceptron_mlp.pkl
│   └── stacking_meta_ensemble.pkl
│
├── src/
│   ├── feature_extractor.py            # 34-feature extraction
│   ├── network_checker.py              # Live DNS, SSL and response checks
│   ├── database.py
│   ├── dataset_generator.py            # Builds the 4-dataset benchmark
│   ├── model_trainer.py                # Cross-validation and training
│   ├── build_notebook.py
│   └── execute_notebook.py
│
├── templates/
│   ├── landing.html
│   ├── login.html
│   ├── register.html
│   ├── index.html                      # URL scanner dashboard
│   ├── batch.html                      # Batch scanner
│   ├── quishing.html                   # QR-code phishing detector
│   ├── admin_charts.html
│   └── api_docs.html
│
├── static/
│   ├── css/style.css
│   └── js/app.js
│
└── test data/
    └── benchmark_testcases_40.csv      # 40 labelled test cases
```

## 🚀 Getting Started

### Prerequisites

- Python 3.9 or newer
- pip
- Git

### 1. Clone the repository

```
git clone https://github.com/ushak7540-sys/PhishShield-AI.git
cd PhishShield-AI
```

### 2. Create a virtual environment (recommended)

```
python -m venv venv
venv\Scripts\activate
```

### 3. Install dependencies

```
pip install -r requirements.txt
```

### 4. Run the web app

```
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

### 5. Or open the notebook

```
jupyter notebook Phishing_Detection_System.ipynb
```

## 📊 Model Benchmark Results

Tested on a holdout set of 5,000 URLs, with 5-fold cross-validation.

| Model | 5-Fold CV Acc | Holdout Test Acc | Precision | Recall | F1-Score | ROC-AUC |
| :---- | :-----------: | :--------------: | :-------: | :----: | :------: | :-----: |
| 🌲 Random Forest | 97.07% | 97.34% | 98.09% | 96.56% | 97.32% | 0.9965 |
| ⚡ XGBoost | 97.33% | 97.70% | 98.34% | 97.04% | 97.68% | 0.9970 |
| 🍃 LightGBM | 97.29% | 97.74% | 98.50% | 96.96% | 97.72% | 0.9974 |
| 🐱 CatBoost | 97.36% | 97.54% | 98.37% | 96.68% | 97.52% | 0.9971 |
| 🧠 MLP | 96.97% | 97.38% | 98.17% | 96.56% | 97.36% | 0.9953 |
| 🏆 Stacking Meta-Ensemble | 97.45% | 97.06% | 97.38% | 96.72% | 97.05% | 0.9953 |

`test data/benchmark_testcases_40.csv` holds 40 extra labelled test cases for quick checks.

## 🔌 API Reference

| Method | Endpoint | Description |
| ------ | -------- | ----------- |
| POST | `/api/predict` | Analyse a single URL, with network checks |
| POST | `/api/batch-predict` | Analyse many URLs in one request |

Full documentation is on the `/api-docs` page of the running app.

## 🔮 Future Enhancements

- [ ] Browser extension that checks links as you browse.
- [ ] Real-time threat-intelligence feeds.
- [ ] Visual explanations of which features made a link look suspicious.
- [ ] Deployment on a public cloud URL.
- [ ] Automated tests and continuous integration.

## 🔒 Security Notes

- Never commit `.env` files, passwords, secret keys or API keys.
- Use a strong, random secret key for the Flask app in production.
- Detection results are predictions, not guarantees. Treat unknown links with care.
- Live network checks contact the scanned domain, so scan unknown links only in a safe environment.

## 👩‍💻 Author

**Usha K**
Computer Science Engineering student, Rajiv Gandhi Institute of Technology (VTU)

- GitHub: [ushak7540-sys](https://github.com/ushak7540-sys)
- LinkedIn: [Usha K](https://www.linkedin.com/in/usha-k-555948364)

---

**🛡️ PhishShield-AI: stopping phishing and quishing before you click.**

## 📸 Screenshots

Here is how PhishShield-AI works.

<img width="975" height="1176" alt="image" src="https://github.com/user-attachments/assets/b110b593-a91b-4f93-b986-d8a74ee6ba0a" />

