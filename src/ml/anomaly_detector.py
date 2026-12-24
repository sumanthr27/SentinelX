from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src.siem.db import get_connection

MODEL_PATH = Path("models/isolation_forest_events.joblib")

CREATE_PREDICTIONS_SQL = """
CREATE TABLE IF NOT EXISTS ml_predictions (
    event_id      UUID PRIMARY KEY REFERENCES security_events(event_id) ON DELETE CASCADE,
    model_name    TEXT NOT NULL,
    is_anomaly    BOOLEAN NOT NULL,
    anomaly_score DOUBLE PRECISION NOT NULL,
    risk_score    INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_level    TEXT NOT NULL CHECK (risk_level IN ('Critical', 'High', 'Medium', 'Low')),
    reason_tags   TEXT NOT NULL,
    scored_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ml_risk_score ON ml_predictions (risk_score DESC);
"""

UPSERT_PREDICTION_SQL = """
INSERT INTO ml_predictions (
    event_id, model_name, is_anomaly, anomaly_score, risk_score, risk_level, reason_tags
) VALUES (%s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (event_id) DO UPDATE SET
    model_name    = EXCLUDED.model_name,
    is_anomaly    = EXCLUDED.is_anomaly,
    anomaly_score = EXCLUDED.anomaly_score,
    risk_score    = EXCLUDED.risk_score,
    risk_level    = EXCLUDED.risk_level,
    reason_tags   = EXCLUDED.reason_tags,
    scored_at     = NOW();
"""

FEATURE_COLS = [
    "hour_utc",
    "is_off_hours",
    "is_failure",
    "is_priv_esc",
    "is_data_export",
    "is_unusual_port",
    "log_bytes_sent",
    "ip_fail_count",
    "ip_total_events",
    "user_event_count",
]


def load_events_df() -> pd.DataFrame:
    query = """
    SELECT event_id::text, timestamp, source_type, host, username, src_ip,
           dst_ip, dst_port, event_type, action, status, bytes_sent, message
    FROM security_events
    ORDER BY timestamp;
    """
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(query)
            rows = cur.fetchall()
            cols = [desc[0] for desc in cur.description]
    return pd.DataFrame(rows, columns=cols)


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    feats = pd.DataFrame(index=df.index)
    ts = pd.to_datetime(df["timestamp"], utc=True)

    feats["hour_utc"] = ts.dt.hour.astype(float)
    feats["is_off_hours"] = feats["hour_utc"].between(0, 5).astype(float)
    feats["is_failure"] = (df["status"] == "failure").astype(float)
    feats["is_priv_esc"] = df["event_type"].isin(["sudo_command", "windows_special_priv"]).astype(float)
    feats["is_data_export"] = (df["action"] == "data_export").astype(float)
    feats["is_unusual_port"] = df["dst_port"].apply(
        lambda p: 1.0 if pd.notna(p) and int(p) not in (80, 443, 53) else 0.0
    )
    feats["log_bytes_sent"] = np.log1p(df["bytes_sent"].fillna(0).astype(float))

    src_ip_key = df["src_ip"].fillna("none")
    user_key = df["username"].fillna("none")
    feats["ip_fail_count"] = feats["is_failure"].groupby(src_ip_key).transform("sum")
    feats["ip_total_events"] = src_ip_key.map(src_ip_key.value_counts()).astype(float)
    feats["user_event_count"] = user_key.map(user_key.value_counts()).astype(float)
    return feats[FEATURE_COLS]


def risk_level_for(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"


def build_reason_tags(row: pd.Series, raw: pd.Series) -> str:
    tags = []
    if row["is_priv_esc"]:
        tags.append("priv_esc")
    if row["is_data_export"]:
        tags.append("data_export")
    if row["is_off_hours"]:
        tags.append("off_hours")
    if row["is_failure"]:
        tags.append("auth_failure")
    if row["ip_fail_count"] >= 5:
        tags.append("brute_force_ip")
    if row["is_unusual_port"]:
        tags.append(f"port_{int(raw['dst_port'])}")
    if pd.notna(raw["bytes_sent"]) and raw["bytes_sent"] >= 500_000:
        tags.append("large_upload")
    return ", ".join(tags) if tags else "behavioral_outlier"


def run_anomaly_detection() -> None:
    df = load_events_df()
    X = build_features(df)

    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("iforest", IsolationForest(n_estimators=150, contamination=0.12, random_state=42)),
    ])
    pipeline.fit(X)

    # decision_function: lower/negative = more anomalous
    raw_scores = pipeline.decision_function(X)
    preds = pipeline.predict(X)  # -1 = anomaly, 1 = normal

    min_s, max_s = float(raw_scores.min()), float(raw_scores.max())
    if max_s == min_s:
        risk_scores = np.zeros(len(raw_scores), dtype=int)
    else:
        normalized = (max_s - raw_scores) / (max_s - min_s)
        risk_scores = np.clip(np.round(normalized * 100), 0, 100).astype(int)

    df["is_anomaly"] = preds == -1
    df["anomaly_score"] = np.round(raw_scores, 4)
    df["risk_score"] = risk_scores
    df["risk_level"] = [risk_level_for(int(s)) for s in risk_scores]
    df["reason_tags"] = [build_reason_tags(X.iloc[i], df.iloc[i]) for i in range(len(df))]

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(CREATE_PREDICTIONS_SQL)
            for row in df.itertuples(index=False):
                cur.execute(
                    UPSERT_PREDICTION_SQL,
                    (
                        row.event_id,
                        "IsolationForest",
                        bool(row.is_anomaly),
                        float(row.anomaly_score),
                        int(row.risk_score),
                        row.risk_level,
                        row.reason_tags,
                    ),
                )
        conn.commit()

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, MODEL_PATH)

    anomaly_count = int(df["is_anomaly"].sum())
    print(f"Scored {len(df)} events -> {anomaly_count} anomalies flagged (saved to PostgreSQL table 'ml_predictions')")
    print(f"Saved model -> {MODEL_PATH}\n")
    print("Top 10 highest-risk events:")
    top = df.sort_values("risk_score", ascending=False).head(10)
    for r in top.itertuples(index=False):
        print(
            f"  [{r.risk_level:<8}] score={r.risk_score:<3} | {r.event_type:<20} | "
            f"{str(r.src_ip):<15} | {r.reason_tags}"
        )


if __name__ == "__main__":
    run_anomaly_detection()