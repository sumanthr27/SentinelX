import uuid
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from src.api.incidents import get_incident_timeline
from src.assistant.soc_assistant import investigate_alert
from src.siem.db import get_connection

app = FastAPI(
    title="SentinelX Security Platform API",
    description="SIEM, ML Anomaly Detection, Threat Intelligence, Incident Management & GenAI SOC Assistant",
    version="1.0.0",
)
from src.api.metrics import setup_metrics
setup_metrics(app)
VALID_STATUS = Literal["Open", "Investigating", "Resolved", "False Positive"]


class StatusUpdate(BaseModel):
    status: VALID_STATUS


class NoteCreate(BaseModel):
    author: str = Field(default="SOC Analyst", min_length=1, max_length=80)
    note: str = Field(..., min_length=1, max_length=2000)


class InvestigateRequest(BaseModel):
    alert_id: str | None = None
    question: str | None = None


@app.get("/health")
def health_check() -> dict:
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1;")
    return {"status": "ok", "service": "sentinelx-api", "database": "connected"}


@app.get("/summary")
def get_summary() -> dict:
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    (SELECT COUNT(*) FROM security_events),
                    (SELECT COUNT(*) FROM alerts),
                    (SELECT COUNT(*) FROM ml_predictions WHERE is_anomaly = TRUE),
                    (SELECT COUNT(*) FROM alert_enrichments WHERE is_malicious = TRUE),
                    (SELECT COUNT(*) FROM incidents),
                    (SELECT COUNT(*) FROM incidents WHERE status = 'Open');
            """)
            events, alerts, anomalies, ioc_hits, incidents, open_inc = cur.fetchone()

            cur.execute("""
                SELECT severity, COUNT(*) FROM alerts GROUP BY severity;
            """)
            by_severity = dict(cur.fetchall())

    return {
        "total_events": events,
        "total_alerts": alerts,
        "ml_anomalies": anomalies,
        "malicious_ioc_matches": ioc_hits,
        "total_incidents": incidents,
        "open_incidents": open_inc,
        "alerts_by_severity": by_severity,
    }


@app.get("/alerts")
def list_alerts(severity: str | None = None) -> list[dict]:
    sql = """
    SELECT
        a.alert_id::text, a.rule_name, a.severity, a.src_ip, a.username, a.host,
        a.event_count, a.first_seen, a.last_seen, a.description, a.status,
        COALESCE(e.is_malicious, FALSE) AS is_malicious,
        COALESCE(e.threat_severity, 'Low') AS ti_severity,
        COALESCE(e.confidence_score, 0) AS ti_confidence,
        COALESCE(e.category, 'No IOC Match') AS ti_category,
        COALESCE((
            SELECT MAX(m.risk_score)
            FROM ml_predictions m
            WHERE m.event_id IN (SELECT jsonb_array_elements_text(a.evidence_event_ids)::uuid)
        ), 0) AS max_ml_risk
    FROM alerts a
    LEFT JOIN alert_enrichments e ON e.alert_id = a.alert_id
    """
    params: list = []
    if severity:
        sql += " WHERE a.severity = %s"
        params.append(severity)
    sql += """
    ORDER BY
        CASE a.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
        max_ml_risk DESC, a.event_count DESC;
    """
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in rows]


@app.get("/incidents")
def list_incidents() -> list[dict]:
    sql = """
    SELECT incident_id::text, group_key, title, severity, status,
           primary_indicator, alert_count, first_seen, last_seen, updated_at
    FROM incidents
    ORDER BY
        CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
        alert_count DESC;
    """
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in rows]


@app.get("/incidents/{incident_id}")
def get_incident_detail(incident_id: str) -> dict:
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT incident_id::text, group_key, title, severity, status,
                       primary_indicator, alert_count, first_seen, last_seen, updated_at
                FROM incidents WHERE incident_id = %s;
                """,
                (incident_id,),
            )
            inc_row = cur.fetchone()
            if not inc_row:
                raise HTTPException(status_code=404, detail="Incident not found")
            incident = dict(zip([d[0] for d in cur.description], inc_row))

            cur.execute(
                """
                SELECT a.alert_id::text, a.rule_name, a.severity, a.src_ip, a.username,
                       a.host, a.event_count, a.description
                FROM incident_alerts ia
                JOIN alerts a ON a.alert_id = ia.alert_id
                WHERE ia.incident_id = %s
                ORDER BY a.first_seen ASC;
                """,
                (incident_id,),
            )
            incident["alerts"] = [dict(zip([d[0] for d in cur.description], r)) for r in cur.fetchall()]

            cur.execute(
                """
                SELECT note_id::text, author, note, created_at
                FROM incident_notes
                WHERE incident_id = %s
                ORDER BY created_at DESC;
                """,
                (incident_id,),
            )
            incident["notes"] = [dict(zip([d[0] for d in cur.description], r)) for r in cur.fetchall()]

    incident["timeline"] = get_incident_timeline(incident_id)
    return incident


@app.patch("/incidents/{incident_id}/status")
def update_incident_status(incident_id: str, payload: StatusUpdate) -> dict:
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE incidents SET status = %s, updated_at = NOW()
                WHERE incident_id = %s
                RETURNING incident_id::text, status;
                """,
                (payload.status, incident_id),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Incident not found")
        conn.commit()
    return {"incident_id": row[0], "status": row[1]}


@app.post("/incidents/{incident_id}/notes")
def add_incident_note(incident_id: str, payload: NoteCreate) -> dict:
    note_id = str(uuid.uuid4())
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM incidents WHERE incident_id = %s;", (incident_id,))
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Incident not found")
            cur.execute(
                """
                INSERT INTO incident_notes (note_id, incident_id, author, note)
                VALUES (%s, %s, %s, %s)
                RETURNING note_id::text, author, note, created_at;
                """,
                (note_id, incident_id, payload.author, payload.note),
            )
            row = cur.fetchone()
            cols = [d[0] for d in cur.description]
        conn.commit()
    return dict(zip(cols, row))


@app.post("/assistant/investigate")
def assistant_investigate(payload: InvestigateRequest) -> dict:
    try:
        return investigate_alert(alert_id=payload.alert_id, question=payload.question)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))