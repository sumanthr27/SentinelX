# SentinelX — Full-Stack AI Cybersecurity & SOC Platform

A modular end-to-end Security Operations platform that collects multi-source logs, streams them through Apache Kafka, normalizes them into PostgreSQL, detects threats with SIEM rules and Machine Learning, enriches IOCs, investigates incidents with a RAG-powered GenAI SOC assistant, and ships via Docker Hub & GitHub Actions.

## Architecture

```text
Linux / Windows / App / Network Logs
        │
        ▼
Python Collector Agent ──► Apache Kafka 4.4 (KRaft) ──► Parser Consumer ──► PostgreSQL 17
                                                                                  │
                 ┌────────────────────────────────┬───────────────────────────────┤
                 ▼                                ▼                               ▼
      7 SQL SIEM Rules & Correlation     ML Threat Detection             Threat Intel Enrichment
      (10 alerts → 4 incidents)          • Random Forest (UNSW-NB15)     • Internal IOC DB
                                         • Isolation Forest (0–100)      • Optional AbuseIPDB API
                 │                                │                               │
                 └────────────────────────────────┴───────────────────────────────┘
                                                  │
                                                  ▼
                             FastAPI Backend + Prometheus (/metrics)
                             + LangChain / FAISS RAG + Gemini 3.5 Flash-Lite
                                                  │
                                                  ▼
                                  Streamlit SOC Dashboard
```

## Key Results
- **Pipeline:** 230 multi-source security events collected, streamed through Kafka (`sentinelx.raw.events`), and normalized into PostgreSQL 17.
- **SIEM & Correlation:** 7 SQL rules raised 10 prioritized alerts (including multi-stage brute-force → privilege escalation chains), auto-grouped into 4 incident tickets with chronological timelines.
- **ML Detection:**
  - **Random Forest** (UNSW-NB15, 175k train / 82k test): **0.9761 ROC-AUC**, **0.8550 binary F1**.
  - **Isolation Forest** (live PostgreSQL events): **26 anomalies** flagged; ranked all 5 attack scenarios at the top (max risk score **100**).
- **Threat Intelligence:** 9/10 alerts enriched with known malicious IOC matches (`Tor Exit`, `Botnet`, `C2 / Exfiltration`).
- **GenAI SOC Assistant:** Retrieves MITRE ATT&CK playbooks via **FAISS** + **LangChain** and generates grounded investigation reports with **Gemini 3.5 Flash-Lite** (offline template fallback included). All containment actions are labeled *Simulated — Requires Analyst Approval*.
- **DevOps & MLOps:**
  - Public Docker images built by **GitHub Actions**: [`sumanthr27/sentinelx-api`](https://hub.docker.com/r/sumanthr27/sentinelx-api) and [`sumanthr27/sentinelx-dashboard`](https://hub.docker.com/r/sumanthr27/sentinelx-dashboard)
  - Optional **Amazon ECR** push & AWS deployment guide in `docs/aws_deployment.md`
  - **Prometheus** metrics endpoint (`/metrics`), **MLflow** experiment tracking (`mlops/track_mlflow.py`), and **PSI Data Drift Detection** (`mlops/drift_check.py`)

## Tech Stack
Python 3.12 · Pandas · NumPy · Scikit-learn · PostgreSQL 17 · Apache Kafka 4.4 (KRaft) · OpenSearch *(compose profile)* · LangChain · FAISS · Google Gemini API · FastAPI · Uvicorn · Streamlit · Docker · Docker Compose · Docker Hub · Amazon ECR · GitHub Actions · AWS · MLflow · Prometheus · Grafana

## Quick Start (Local)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Generate, collect, parse, load, detect, enrich, group incidents
python src/collector/log_generator.py
python src/collector/collector_agent.py
python -m src.siem.parser
python -m src.siem.db
python -m src.siem.rules
python -m src.ml.anomaly_detector
python -m src.threat_intel.enrich
python -m src.assistant.rag
python -m src.api.incidents

# Launch Backend & Dashboard (in separate terminals)
uvicorn src.api.main:app --reload --port 8000
python -m streamlit run src/dashboard/app.py
```

## MLOps & Tests
```powershell
python -m pytest -v
python -m mlops.track_mlflow
python -m mlops.drift_check
```

## Environment Variables (`.env`, never committed)
- `DATABASE_URL` — PostgreSQL connection URI
- `KAFKA_BOOTSTRAP_SERVERS` — Kafka broker address (default `localhost:9092`)
- `GEMINI_API_KEY` — Optional Google AI Studio key for live GenAI reports
- `ABUSEIPDB_API_KEY` — Optional AbuseIPDB key for live IP reputation lookups