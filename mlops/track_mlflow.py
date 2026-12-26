import json
from pathlib import Path

import mlflow

from src.siem.db import get_connection

RF_METRICS_PATH = Path("models/rf_metrics.json")
EXPERIMENT_NAME = "SentinelX-Threat-Detection"


def log_experiments() -> None:
    mlflow.set_tracking_uri("sqlite:///mlflow.db")
    mlflow.set_experiment(EXPERIMENT_NAME)

    # 1. Log Random Forest (UNSW-NB15) metrics & metadata
    if RF_METRICS_PATH.exists():
        rf_metrics = json.loads(RF_METRICS_PATH.read_text(encoding="utf-8"))
        with mlflow.start_run(run_name="random-forest-unsw-nb15") as run:
            mlflow.log_params({
                "model_type": "RandomForestClassifier",
                "dataset": rf_metrics.get("dataset", "UNSW-NB15"),
                "n_estimators": 100,
                "max_depth": 18,
                "class_weight": "balanced_subsample",
                "train_rows": rf_metrics.get("train_rows", 0),
                "test_rows": rf_metrics.get("test_rows", 0),
            })
            numeric_metrics = {
                k: float(v) for k, v in rf_metrics.items() if isinstance(v, (int, float))
            }
            mlflow.log_metrics(numeric_metrics)
            mlflow.log_artifact(str(RF_METRICS_PATH))
            print(f"Logged RF run -> {run.info.run_id} (ROC-AUC={rf_metrics.get('binary_roc_auc')})")

    # 2. Log Isolation Forest live event scoring stats from PostgreSQL
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    COUNT(*),
                    SUM(CASE WHEN is_anomaly THEN 1 ELSE 0 END),
                    AVG(risk_score)::float,
                    MAX(risk_score)
                FROM ml_predictions;
            """)
            total, anomalies, avg_risk, max_risk = cur.fetchone()

    with mlflow.start_run(run_name="isolation-forest-live-events") as run:
        mlflow.log_params({
            "model_type": "IsolationForest",
            "n_estimators": 150,
            "contamination": 0.12,
            "feature_count": 10,
        })
        mlflow.log_metrics({
            "events_scored": float(total or 0),
            "anomalies_flagged": float(anomalies or 0),
            "avg_risk_score": round(float(avg_risk or 0), 2),
            "max_risk_score": float(max_risk or 0),
        })
        print(f"Logged IF run -> {run.info.run_id} (anomalies={anomalies}/{total}, max_risk={max_risk})")

    print(f"\nSaved experiment '{EXPERIMENT_NAME}' -> ./mlruns")


if __name__ == "__main__":
    log_experiments()
