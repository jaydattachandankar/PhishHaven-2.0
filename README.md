# PhishHaven 2.0 — An Adaptive, Explainable, Real-Time AI Phishing Detection System

> **Tagline:** Detect. Understand. Stay Safe.

PhishHaven 2.0 is a production-quality, explainable, and adaptive AI-based phishing URL detection system built as a final-year Computer Engineering project. It overcomes the limitations of classic phishing detectors by integrating multimodal feature extraction (lexical, pattern, webpage structural HTML, and redirect chain metrics), SSRF-protected safe URL resolution, ensemble machine learning, transparent 0–100 risk scoring, and Explainable AI (XAI) feature contribution breakdown.

---

## 🌟 Key Features

1. **Multimodal Feature Extraction (25+ Features)**:
   - **Lexical**: URL length, domain length, path length, dot/hyphen/digit/special char counts, subdomain depth, URL entropy, HTTPS usage, percent-encoding density.
   - **Pattern Recognition**: Sensitive login/banking/verification/urgency keywords, brand impersonation indicators, typosquatting (e.g. `paypa1`), combosquatting, and Unicode/IDN homographs.
   - **Webpage Structural HTML**: Login forms, password input fields, external form target domains, hidden elements, and obfuscated JavaScript patterns.
2. **Safe URL & Redirect Resolution**:
   - SSRF protection blocking RFC 1918 private IPs (`127.0.0.1`, `10.0.0.0/8`, `192.168.0.0/16`), cloud metadata (`169.254.169.254`), and loopback hostnames.
   - Traces up to 5 redirect hops safely with strict 3-second timeouts and 1MB response size limits.
3. **Transparent Risk-Scoring Engine (0–100)**:
   - `0 – 29`: **Safe** (Green)
   - `30 – 69`: **Suspicious** (Amber/Yellow)
   - `70 – 100`: **Phishing** (Red)
   - Combined scoring: ML Ensemble Probability (60%), Lexical & Heuristics (20%), Redirect & HTML Anomalies (15%), Domain reputation flags (5%).
4. **Explainable AI (XAI)**:
   - Human-readable bullet point reasons explaining every prediction.
   - Detailed feature influence breakdown showing top risk contributors and risk-reducing safe factors.
5. **Empirical ML Benchmark Comparison**:
   - Dataset pipeline evaluates 7 machine learning models: **Gradient Boosting Classifier, XGBoost, Random Forest, Extra Trees, Support Vector Machine, Decision Tree, and Logistic Regression**.
   - Performance metrics computed: Accuracy, Precision, Recall, F1-Score, True Positive Rate (TPR), True Negative Rate (TNR), False Positive Rate (FPR), ROC-AUC, and Prediction Latency.
6. **Persistence & Feedback Loop**:
   - SQLAlchemy ORM with SQLite database storing URLs, analysis results, extracted features, feedback, and model versions.

---

## 🏗️ System Architecture

```
User / Client
      │
      ▼
React + Vite Frontend (Cybersecurity Dashboard)
      │
      ▼ (REST API / JSON)
FastAPI Backend Services
  ├── URL Normalizer & SSRF Security Checker
  ├── Safe Redirect & Webpage Resolver
  ├── Multimodal Feature Extractor (Lexical, Pattern, Webpage HTML)
  ├── ML Inference Engine (Exported Joblib Model: XGBoost / Random Forest)
  ├── Explainable AI (XAI) Engine
  ├── Transparent Risk Scoring Engine
  └── Database Persistence Layer (SQLAlchemy ORM + SQLite)
```

---

## 🛠️ Technology Stack

- **Frontend**: React, Vite, Tailwind CSS, Recharts, Lucide Icons, Axios
- **Backend**: Python 3.11, FastAPI, Pydantic, Uvicorn, SQLAlchemy, Pytest
- **Machine Learning**: Scikit-Learn, XGBoost, LightGBM, Pandas, NumPy, Joblib
- **Database**: SQLite (SQLAlchemy ORM) / PostgreSQL compatible
- **Infrastructure**: Docker, Docker Compose, Environment Variables

---

## 🚀 Quick Start (Local Setup)

### Prerequisites
- Node.js (v18+) & npm
- Python (v3.10+)

### 1. Backend Setup & ML Model Training
```bash
# Navigate to project root
cd phishhaven-2.0

# Train ML Models & Export Best Model
python scripts/run_pipeline.py

# Start FastAPI Backend
cd backend
python app/main.py
```
Backend API will be accessible at: `http://localhost:8000` (API Docs at `http://localhost:8000/docs`).

### 2. Frontend Setup
```bash
# In a new terminal, navigate to frontend
cd phishhaven-2.0/frontend

# Install dependencies & start dev server
npm install
npm run dev
```
Frontend Dashboard will be accessible at: `http://localhost:3000`.

---

## 🐳 Docker Deployment

To run the full stack via Docker Compose:
```bash
docker-compose up --build
```

---

## 🧪 Running Automated Tests

```bash
cd backend
python -m pytest tests/
```

---

## 📄 License
This project is released under the [MIT License](LICENSE).
