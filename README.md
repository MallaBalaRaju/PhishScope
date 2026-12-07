# PhishScope

> **AI-Powered Email Threat Detection & Infrastructure-Aware Forensics**

PhishScope is a full-stack phishing email forensics platform built for cybersecurity analysts, SOC teams, and academic researchers. It combines RFC-compliant header forensics, SPF/DKIM/DMARC authentication analysis, modular machine learning inference, infrastructure intelligence, interactive relationship graphs, and a Gemini AI investigation assistant inside a clean light enterprise console with zero permanent data retention.

---

## Key Features

| Module | Capability |
|--------|------------|
| **Email Ingestion** | Upload raw `.eml` / `.txt` / `.msg` files (up to 15 MB), paste RFC 5322 headers/body, or load synthetic test fixtures |
| **Header Forensics** | Chronological SMTP `Received` hop reconstruction, transit delta & clock-reversal detection, IP classification, From/Reply-To mismatch checks |
| **Auth Forensics** | SPF, DKIM, and DMARC identifier alignment with explicit provenance tracking (`reported_in_headers`) |
| **URL & Content Analysis** | Defanged URL extraction (`hxxp://`, `[.]`), anchor/href mismatch detection, Punycode/IDN checks, shortener flagging, SHA-256 attachment hashing |
| **ML Classification** | Provider-independent `ModelRegistry` with 6 adapters, immutable per-run version snapshots, and optional Python FastAPI serving |
| **Infrastructure Intel** | Safe passive DNS and reverse PTR resolution with explicit attribution & geolocation limitations |
| **Graph Correlation** | Interactive single-email and session-wide infrastructure node-link correlation graphs |
| **Gemini AI Assistant** | 5-pillar evidence-grounded investigation briefings operating strictly on structured forensic findings |
| **Forensic Exports** | Canonical JSON (Schema 1.0.0), multi-section PDF reports, printable report modal, and 12-sheet Excel workbooks |
| **Privacy-First** | In-memory session store only — raw email bodies are never written to disk or used for training |

---

## Architecture

```text
PhishScope/
├── server/                        # Node.js / Express backend (TypeScript)
│   ├── pipeline.ts                # End-to-end forensic analysis pipeline
│   ├── parser/                    # RFC MIME email parser (mailparser)
│   ├── forensics/                 # Header, authentication, and content forensics
│   ├── fusion/                    # Evidence fusion & risk scoring engine
│   ├── ml/                        # ModelRegistry, feature extractor & 6 adapters
│   ├── intelligence/              # DNS / PTR infrastructure enrichment
│   ├── graph/                     # Single-email & session correlation graph engine
│   ├── assistant/                 # Gemini evidence-grounded assistant
│   ├── store/                     # In-memory session store
│   └── fixtures/                  # Standardized synthetic test email fixtures
│
├── ml-service/                    # Optional Python FastAPI ML microservice
│   ├── main.py                    # FastAPI entry point (port 8000)
│   ├── models.py                  # Model inference adapters
│   ├── schemas.py                 # Pydantic request/response contracts
│   ├── requirements.txt           # Python dependencies
│   ├── saved_models/              # Trained .pkl artifacts (git-ignored)
│   └── training/                  # Training & GBDT refinement scripts
│       ├── train_all_models.py
│       ├── train_pipeline.py
│       └── refine_gbdt.py
│
├── src/                           # React 19 + Tailwind CSS v4 frontend
│   ├── components/                # Dashboard, Ingest, Workspace, Correlation, Tests, Settings & Modals
│   ├── export/                    # JSON, PDF, and Excel (XLSX) export builders
│   └── types/                     # Shared TypeScript forensic types
│
├── tests/                         # Automated verification suite (58 tests)
├── dataset/                       # Local CSV training corpora (git-ignored)
├── .env.example                   # Environment variable template
├── run_phishscope.bat             # Windows launcher for ML service + web app
└── server.ts                      # Express + Vite server entry point (port 3000)
```

---

## Machine Learning Architecture

### Registered Adapters (`ModelRegistry`)

The Node backend registers **6 standardized adapters** with runtime switching (`Settings` tab) and immutable version snapshot locking per analysis:

1. `unconfigured-baseline` — Safe default heuristic/unconfigured state
2. `tfidf-logistic-regression` — Logistic Regression + TF-IDF adapter
3. `tfidf-linear-svm` — Linear SVM + TF-IDF adapter (hyperplane margin semantics)
4. `gbdt-structured-forensics` — XGBoost GBDT on structured four-state forensic features
5. `transformer-classifier` — Transformer TF-IDF / SGD classifier adapter
6. `remote-http-serving` — SSRF-hardened HTTP connector (`RemoteHttpServingAdapter`) for external FastAPI / TorchServe / Triton endpoints

### Trained Artifacts (`ml-service/saved_models/`)

- `lr_tfidf_pipeline.pkl`
- `svm_tfidf_pipeline.pkl`
- `gbdt_xgboost_model.pkl` (+ `gbdt_feature_names.pkl`, `gbdt_feature_importance.pkl`)
- `transformer_tfidf_pipeline.pkl`

---

## Getting Started

### Prerequisites

| Tool | Version |
|------|---------|
| Node.js | >= 18.x |
| npm | >= 9.x |
| Python (optional, for `ml-service`) | >= 3.10 |

### 1. Clone the Repository

```bash
git clone https://github.com/MallaBalaRaju/PhishScope.git
cd PhishScope
```

### 2. Configure Environment Variables

```bash
cp .env.example .env
```

Update `.env` with your configuration:

```env
GEMINI_API_KEY="your_gemini_api_key_here"
APP_URL="http://localhost:3000"
```

> Obtain a Gemini API key at [aistudio.google.com/apikey](https://aistudio.google.com/apikey). Without `GEMINI_API_KEY`, the assistant falls back deterministically while keeping all forensic pipelines operational.

### 3. Install Node.js Dependencies

```bash
npm install
```

### 4. Set Up Python ML Microservice (Optional)

```bash
cd ml-service
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
cd ..
```

To train or refresh `.pkl` models from CSV files in `dataset/`:

```bash
cd ml-service
python training/train_all_models.py
python training/refine_gbdt.py
cd ..
```

### 5. Run the Application

**Option A — Windows One-Click Launcher:**

```bat
run_phishscope.bat
```

**Option B — Manual (Two Terminals):**

Terminal 1 (Python ML Service — optional):
```bash
cd ml-service
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS/Linux
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

Terminal 2 (Node + Vite Web App):
```bash
npm run dev
```

Open **[http://localhost:3000](http://localhost:3000)**.

---

## Scripts & Verification

```bash
npm run lint     # TypeScript typecheck (tsc --noEmit)
npm run build    # Production Vite bundle into dist/
npm test         # Run all 58 automated unit & integration tests (tests/run_tests.ts)
```

You can also execute the test suite directly from the **Tests** tab in the UI (`POST /api/test/run`).

---

## API Reference

### Node.js Express API (`server.ts`, port `3000`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/health` | `GET` | Service status, provider configuration, and session metrics |
| `/api/fixtures` | `GET` | List synthetic forensic test fixtures |
| `/api/analyze/sample` | `POST` | Run analysis pipeline on a synthetic fixture |
| `/api/analyze/paste` | `POST` | Analyze pasted raw RFC email headers or body text |
| `/api/analyze/upload` | `POST` | Analyze uploaded `.eml` / `.txt` / `.msg` content |
| `/api/analyses` | `GET` / `DELETE` | List all session analyses or wipe in-memory session store |
| `/api/analyses/:id` | `GET` | Retrieve full forensic analysis record |
| `/api/analyses/:id/notes` | `POST` | Save session-scoped analyst case notes |
| `/api/analyses/:id/assistant` | `POST` | Generate Gemini 5-pillar investigation briefing |
| `/api/graph/session` | `GET` | Retrieve multi-email infrastructure correlation graph |
| `/api/models` | `GET` | List registered ML adapters and health status |
| `/api/models/select` | `POST` | Switch the active ML adapter |
| `/api/models/remote` | `GET` | Inspect remote HTTP serving connector config |
| `/api/models/remote/configure` | `POST` | Validate and update SSRF-hardened remote endpoint |
| `/api/test/run` | `POST` | Execute the 58-test forensic verification suite |

### Python ML Microservice (`ml-service/main.py`, port `8000`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | `GET` | Service metadata and available endpoints |
| `/health` | `GET` | Health and experimental validation status |
| `/models` | `GET` | Enumerate loaded Python model adapters |
| `/predict` | `POST` | Predict from `StandardizedModelFeatures` (`Schema 2.0.0`) |

---

## Privacy & Security Design

- **Zero disk retention:** Uploaded `.eml` files and pasted email bodies are processed strictly in memory and never persisted to disk.
- **One-click session wipe:** Analysts can purge all in-memory analyses, findings, and correlation graphs from the navbar or **Settings**.
- **Sanitized AI & export boundaries:** The Gemini assistant receives structured forensic indicators rather than raw email bodies; exports omit sensitive raw snippets by default unless explicitly enabled.
- **SSRF-hardened remote ML connector:** Blocks cloud metadata (`169.254.169.254`) and private RFC 1918 ranges for external endpoints, enforces HTTPS outside localhost, and avoids silent fallback on remote failures.
- **Secrets management:** API keys live only in `.env` (git-ignored).

---

## Tech Stack

- **Frontend:** React 19, TypeScript, Tailwind CSS v4, Vite 8, Lucide React, Motion
- **Backend:** Node.js, Express 4, `tsx`, `mailparser`, `@google/genai`, `jspdf`, `jspdf-autotable`, `xlsx`
- **ML Microservice:** Python, FastAPI, Uvicorn, Pydantic, scikit-learn, XGBoost, joblib

---

## License

Developed for academic research and cybersecurity forensic education.
