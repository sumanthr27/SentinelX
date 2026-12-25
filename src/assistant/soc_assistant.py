import argparse
import os

from dotenv import load_dotenv
from langchain_core.prompts import ChatPromptTemplate

from src.assistant.rag import retrieve_playbooks
from src.siem.db import get_connection

ALERT_CONTEXT_SQL = """
SELECT
    a.alert_id::text,
    a.rule_name,
    a.severity,
    a.src_ip,
    a.username,
    a.host,
    a.event_count,
    a.first_seen,
    a.last_seen,
    a.description,
    COALESCE(e.is_malicious, FALSE) AS is_malicious,
    COALESCE(e.threat_severity, 'Low') AS threat_severity,
    COALESCE(e.confidence_score, 0) AS ti_confidence,
    COALESCE(e.category, 'No IOC Match') AS ti_category,
    COALESCE(e.source_feed, 'Internal TI DB') AS ti_source,
    COALESCE((
        SELECT MAX(m.risk_score)
        FROM ml_predictions m
        WHERE m.event_id IN (
            SELECT jsonb_array_elements_text(a.evidence_event_ids)::uuid
        )
    ), 0) AS max_ml_risk
FROM alerts a
LEFT JOIN alert_enrichments e ON e.alert_id = a.alert_id
"""

PROMPT_TEMPLATE = ChatPromptTemplate.from_messages([
    (
        "system",
        "You are SentinelX, a senior SOC analyst assistant. "
        "Be concise, factual, and grounded ONLY in the alert telemetry and retrieved playbooks. "
        "All containment actions (like blocking an IP or isolating a host) must be labeled "
        "'Simulated - Requires Analyst Approval'."
    ),
    (
        "human",
        "Investigate this security alert and answer the analyst's request.\n\n"
        "=== ALERT TELEMETRY ===\n"
        "Alert ID      : {alert_id}\n"
        "Rule          : {rule_name}\n"
        "Severity      : {severity}\n"
        "Host          : {host}\n"
        "Username      : {username}\n"
        "Source IP     : {src_ip}\n"
        "Events        : {event_count} ({first_seen} -> {last_seen})\n"
        "Description   : {description}\n"
        "ML Risk Score : {max_ml_risk}/100 (Isolation Forest)\n"
        "Threat Intel  : malicious={is_malicious} | {ti_severity} ({ti_confidence}%) | {ti_category} [{ti_source}]\n\n"
        "=== RETRIEVED PLAYBOOKS (RAG) ===\n"
        "{playbook_context}\n\n"
        "=== ANALYST REQUEST ===\n"
        "{question}\n\n"
        "Respond with sections: 1) Incident Summary, 2) Why It Is Suspicious, "
        "3) Recommended Investigation Steps, 4) Proposed Containment (Requires Analyst Approval)."
    ),
])


def fetch_alert_context(alert_id: str | None = None) -> dict:
    with get_connection() as conn:
        with conn.cursor() as cur:
            if alert_id:
                cur.execute(ALERT_CONTEXT_SQL + " WHERE a.alert_id = %s;", (alert_id,))
            else:
                cur.execute(
                    ALERT_CONTEXT_SQL
                    + " ORDER BY CASE a.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, "
                    "a.event_count DESC LIMIT 1;"
                )
            row = cur.fetchone()
            if not row:
                raise ValueError("No matching alert found in PostgreSQL.")
            cols = [d[0] for d in cur.description]
    return dict(zip(cols, row))


def _offline_report(alert: dict, playbooks: list[dict], question: str) -> str:
    pb_sources = ", ".join(f"{p['source']} ({p['score']})" for p in playbooks)
    return (
        f"[OFFLINE MODE - add GEMINI_API_KEY to .env for full GenAI narrative]\n\n"
        f"1) Incident Summary\n"
        f"   [{alert['severity']}] {alert['rule_name']} on {alert['host']} "
        f"(user={alert['username']}, src_ip={alert['src_ip']}, events={alert['event_count']}).\n"
        f"   {alert['description']}\n\n"
        f"2) Why It Is Suspicious\n"
        f"   - Isolation Forest ML Risk Score: {alert['max_ml_risk']}/100\n"
        f"   - Threat Intel: {alert['ti_category']} ({alert['threat_severity']}, {alert['ti_confidence']}% confidence)\n\n"
        f"3) Matched Playbooks (FAISS RAG): {pb_sources}\n"
        f"{playbooks[0]['content']}\n\n"
        f"4) Analyst Question: {question}"
    )


def investigate_alert(alert_id: str | None = None, question: str | None = None) -> dict:
    load_dotenv()
    alert = fetch_alert_context(alert_id)
    query = f"{alert['rule_name']} {alert['description']} {question or ''}"
    playbooks = retrieve_playbooks(query, k=2)
    pb_context = "\n\n---\n\n".join(
        f"[{p['source']} | similarity={p['score']}]\n{p['content']}" for p in playbooks
    )
    analyst_q = question or "Summarize this incident, explain why it is suspicious, and recommend next steps."

    api_key = os.getenv("GEMINI_API_KEY")
    if api_key:
        from langchain_google_genai import ChatGoogleGenerativeAI

        model_name = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
        llm = ChatGoogleGenerativeAI(
            model=model_name,
            google_api_key=api_key,
            temperature=0.2,
        )
        chain = PROMPT_TEMPLATE | llm
        response = chain.invoke({
            "alert_id": alert["alert_id"],
            "rule_name": alert["rule_name"],
            "severity": alert["severity"],
            "host": alert["host"],
            "username": alert["username"],
            "src_ip": alert["src_ip"],
            "event_count": alert["event_count"],
            "first_seen": str(alert["first_seen"]),
            "last_seen": str(alert["last_seen"]),
            "description": alert["description"],
            "max_ml_risk": alert["max_ml_risk"],
            "is_malicious": alert["is_malicious"],
            "ti_severity": alert["threat_severity"],
            "ti_confidence": alert["ti_confidence"],
            "ti_category": alert["ti_category"],
            "ti_source": alert["ti_source"],
            "playbook_context": pb_context,
            "question": analyst_q,
        })
        if isinstance(response.content, list):
            analysis = "\n".join(
                b.get("text", "")
                for b in response.content
                if isinstance(b, dict) and b.get("type") == "text"
            ).strip()
        else:
            analysis = str(response.content)
        mode = model_name
    else:
        analysis = _offline_report(alert, playbooks, analyst_q)
        mode = "offline-rag"

    return {"alert": alert, "playbooks": playbooks, "analysis": analysis, "mode": mode}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SentinelX GenAI RAG SOC Assistant")
    parser.add_argument("--alert-id", default=None, help="Specific alert UUID (defaults to highest severity)")
    parser.add_argument("--question", default=None, help="Custom analyst question")
    args = parser.parse_args()

    result = investigate_alert(alert_id=args.alert_id, question=args.question)
    print(f"=== SentinelX SOC Assistant ({result['mode']}) ===\n")
    print(result["analysis"])