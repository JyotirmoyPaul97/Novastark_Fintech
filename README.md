# SENTINEL-UPI — National & International Cyber-Financial Threat Intelligence Platform

[Cick Here to launch The App](https://practical-tranquility-production-1c6ce4fe.up.railway.app/)

A modular, government-grade AI cybersecurity ecosystem designed to detect, analyze, prevent, and report UPI payment fraud, multilingual scam messages, phishing portals, and coordinated fraud rings in collaboration with **MeitY, I4C, NPCI, RBI, State Cybercrime Departments, and US CISA / FinCEN** liaison teams.

> **Important Integration Boundary**: During development, SentinelUPI operates in `simulated_psp_sandbox` mode using synthetic transaction data and an explicit `AuthorizedPSPAdapter` interface. Real-world transaction interception or blocking must only be performed inside authorized bank/PSP/NPCI financial rails.

---

## Core Modules Implemented

1. **Real-Time UPI Fraud Detection (`backend/app/ai/transaction_engine.py`)**: Hybrid ensemble (`XGBoost` + `LightGBM` + `RandomForest` + `IsolationForest` + `MLP Autoencoder` + deterministic rules) producing 0–100 risk scores, explainable feature attributions, and `Safe` non-guarantee advisories.
2. **Multilingual Scam Message Detection (`backend/app/ai/multilingual_nlp.py`)**: Supports **17+ languages** (English, Hindi, Marathi, Bengali, Tamil, Telugu, Gujarati, Kannada, Malayalam, Chinese, Japanese, Korean, German, Spanish, French, Italian, Russian + Hinglish) with TF-IDF char/word n-grams, Calibrated Logistic Regression, Neural MLP, and an `IndicBERT` pluggable adapter hook.
3. **Scam Link & Website Scanner (`backend/app/ai/url_scanner.py`)**: Detects typosquatting (SBI, HDFC, ICICI, NPCI, RBI, UIDAI, MeitY, IRS, CISA), Punycode (`xn--`) homoglyphs, URL shorteners, malicious `.apk`/`.exe` downloads, open redirects, and threat watchlist matches.
4. **AI Governance & Drift Monitor (`backend/app/ai/drift_monitor.py`)**: Tracks Precision, Recall, F1, FPR, FNR, ROC-AUC, PR-AUC, latency, PSI feature drift, and strictly quarantines unverified citizen reports (`verified_by_analyst=False`) so production models are never auto-retrained on unverified data.
5. **Real-Time Alert System (`backend/app/api/alerts.py`)**: WebSocket (`/ws/alerts`) + REST feed with tiered Critical/High/Medium/Low alerts.
6. **Citizen Cyber Safety Web & Mobile Apps (`frontend/`, `mobile/`)**: Mobile OTP login, explicit SMS consent management, DPDP Act right-to-erasure, message/URL/UPI/QR/screenshot analyzers, fraud reporting, and emergency guidance (`1930` / `cybercrime.gov.in` / `ic3.gov`).
7. **National Fraud Reporting System (`backend/app/api/reports.py`)**: Encrypted evidence at rest, duplicate-report suppression & corroboration, anti-abuse throttling, and privacy-safe public advisories.
8. **Government Administration & SOC Dashboard (`frontend/src/components/GovSocDashboard.tsx`)**: RBAC + MFA access, Geo Heatmap, Time-Series + 3-Day Trend Forecast, Investigation Queue, CSV export, and Cryptographic Hash-Chained Audit Ledger.
9. **Fraud Network Graph Intelligence (`backend/app/ai/graph_intel.py`)**: NetworkX cluster detection & 2-hop GNN-style risk propagation that explicitly distinguishes `verified_evidence` edges from `suspected_correlation` edges.
10. **AI Cybersecurity Assistant (`backend/app/ai/assistant.py`)**: Conversational guidance with active credential detection & redaction (never requests UPI PIN, ATM PIN, OTP, CVV, or passwords).

---

## Quick Start (Unified Website — Single Command)

### Option A: One-Click Local Website (No Separate Frontend Proxy Needed)
Run from the project root (`c:\FINTECH_AND_SECURE_BANKING`):
```powershell
.\start_app.ps1
```
(Or double-click `start_app.bat` on Windows.)
- **Website (Citizen + SOC Portal)**: `http://127.0.0.1:8000`
- **API Docs**: `http://127.0.0.1:8000/docs`

### Option B: Deploy as a Public Website for All Users (Cloud / HTTPS)
This repository includes a unified multi-stage [`Dockerfile`](Dockerfile) and cloud blueprints so anyone can deploy it as a public website:
- **Render (One-Click Blueprint)**: Push this repo to GitHub and connect it on [Render](https://render.com) — `render.yaml` automatically builds the React frontend + FastAPI ML backend and serves a public `https://<your-app>.onrender.com` URL.
- **Railway**: Connect the repo on [Railway](https://railway.app) — `railway.json` builds `Dockerfile` and exposes your public HTTPS domain.
- **Docker / Google Cloud Run**:
  ```powershell
  docker build -t sentinel-upi .
  docker run -p 8000:8000 -e PORT=8000 sentinel-upi
  ```

### Option C: Developer Two-Terminal Mode
```powershell
# Terminal 1 — Backend API
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000

# Terminal 2 — Frontend Hot-Reload Dev Server (http://localhost:5173)
cd frontend
npm run dev
```

### Run Automated Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
