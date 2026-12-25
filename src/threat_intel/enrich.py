import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import psycopg
from dotenv import load_dotenv

from src.siem.db import get_connection

CREATE_TI_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS threat_intel (
    indicator        TEXT PRIMARY KEY,
    indicator_type   TEXT NOT NULL CHECK (indicator_type IN ('ip', 'domain')),
    category         TEXT NOT NULL,
    threat_severity  TEXT NOT NULL CHECK (threat_severity IN ('Critical', 'High', 'Medium', 'Low')),
    confidence_score INTEGER NOT NULL CHECK (confidence_score BETWEEN 0 AND 100),
    source_feed      TEXT NOT NULL,
    description      TEXT NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alert_enrichments (
    alert_id         UUID PRIMARY KEY REFERENCES alerts(alert_id) ON DELETE CASCADE,
    src_ip           TEXT,
    matched_ioc      TEXT REFERENCES threat_intel(indicator),
    is_malicious     BOOLEAN NOT NULL DEFAULT FALSE,
    threat_severity  TEXT,
    confidence_score INTEGER,
    category         TEXT,
    source_feed      TEXT,
    notes            TEXT,
    enriched_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""

# Internal threat intel feed (simulated IOCs for our controlled lab)
SEED_IOCS = [
    (
        "185.220.101.45", "ip", "Tor Exit / Brute-Force Scanner", "Critical", 95,
        "SentinelX-Lab-Feed", "Known SSH brute-force source and anonymous exit relay."
    ),
    (
        "45.155.205.233", "ip", "Credential Stuffing / Botnet", "Critical", 92,
        "SentinelX-Lab-Feed", "Repeated RDP/Windows logon brute-force campaigns observed."
    ),
    (
        "194.26.135.80", "ip", "C2 Server / Data Exfiltration", "High", 88,
        "SentinelX-Lab-Feed", "Associated with unauthorized data exports and port 4444 C2 traffic."
    ),
    (
        "evil-exfil-drop.example", "domain", "Exfiltration Domain", "High", 90,
        "SentinelX-Lab-Feed", "Suspicious dynamic DNS domain used in simulated C2 beacons."
    ),
    (
        "login-verify-corp.example", "domain", "Phishing", "Medium", 75,
        "SentinelX-Lab-Feed", "Credential harvesting lookalike domain."
    ),
]


def init_and_seed_ti(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        cur.execute(CREATE_TI_TABLES_SQL)
        for ioc in SEED_IOCS:
            cur.execute(
                """
                INSERT INTO threat_intel (
                    indicator, indicator_type, category, threat_severity,
                    confidence_score, source_feed, description, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (indicator) DO UPDATE SET
                    category         = EXCLUDED.category,
                    threat_severity  = EXCLUDED.threat_severity,
                    confidence_score = EXCLUDED.confidence_score,
                    source_feed      = EXCLUDED.source_feed,
                    description      = EXCLUDED.description,
                    updated_at       = EXCLUDED.updated_at;
                """,
                (*ioc, datetime.now(timezone.utc)),
            )
    conn.commit()


def lookup_abuseipdb_optional(ip: str, api_key: str | None) -> dict | None:
    """Optional live feed lookup when ABUSEIPDB_API_KEY is set in .env."""
    if not api_key:
        return None
    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode(
        {"ipAddress": ip, "maxAgeInDays": 90}
    )
    req = urllib.request.Request(
        url, headers={"Key": api_key, "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))["data"]
            score = int(data.get("abuseConfidenceScore", 0))
            severity = "Critical" if score >= 85 else "High" if score >= 60 else "Medium" if score >= 25 else "Low"
            return {
                "is_malicious": score >= 25,
                "threat_severity": severity,
                "confidence_score": score,
                "category": f"AbuseIPDB ({data.get('totalReports', 0)} reports)",
                "source_feed": "AbuseIPDB Live API",
                "notes": f"ISP: {data.get('isp', 'unknown')} | Country: {data.get('countryCode', '??')}",
            }
    except Exception as exc:
        print(f"  [warn] AbuseIPDB lookup failed for {ip}: {exc}")
        return None


def enrich_alerts() -> None:
    load_dotenv()
    abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY")

    with get_connection() as conn:
        init_and_seed_ti(conn)

        with conn.cursor() as cur:
            cur.execute("SELECT alert_id::text, rule_name, src_ip, host FROM alerts;")
            alerts = cur.fetchall()

            cur.execute("SELECT indicator, category, threat_severity, confidence_score, source_feed, description FROM threat_intel;")
            ti_map = {row[0]: row[1:] for row in cur.fetchall()}

            matched_count = 0
            for alert_id, rule_name, src_ip, host in alerts:
                candidate = src_ip if src_ip in ti_map else host if host in ti_map else None

                if candidate:
                    cat, sev, conf, feed, desc = ti_map[candidate]
                    matched_count += 1
                    record = (alert_id, candidate, candidate, True, sev, conf, cat, feed, desc)
                else:
                    live = lookup_abuseipdb_optional(src_ip, abuseipdb_key) if src_ip else None
                    if live:
                        record = (
                            alert_id, src_ip, None, live["is_malicious"],
                            live["threat_severity"], live["confidence_score"],
                            live["category"], live["source_feed"], live["notes"],
                        )
                    else:
                        record = (
                            alert_id, src_ip, None, False, "Low", 0,
                            "No IOC Match", "Internal TI DB", "Indicator not listed in current threat feeds."
                        )

                cur.execute(
                    """
                    INSERT INTO alert_enrichments (
                        alert_id, src_ip, matched_ioc, is_malicious, threat_severity,
                        confidence_score, category, source_feed, notes, enriched_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
                    ON CONFLICT (alert_id) DO UPDATE SET
                        src_ip           = EXCLUDED.src_ip,
                        matched_ioc      = EXCLUDED.matched_ioc,
                        is_malicious     = EXCLUDED.is_malicious,
                        threat_severity  = EXCLUDED.threat_severity,
                        confidence_score = EXCLUDED.confidence_score,
                        category         = EXCLUDED.category,
                        source_feed      = EXCLUDED.source_feed,
                        notes            = EXCLUDED.notes,
                        enriched_at      = NOW();
                    """,
                    record,
                )
        conn.commit()

        with conn.cursor() as cur:
            cur.execute("""
                SELECT a.rule_name, e.src_ip, e.threat_severity, e.confidence_score, e.category
                FROM alert_enrichments e
                JOIN alerts a ON a.alert_id = e.alert_id
                ORDER BY e.confidence_score DESC, a.rule_name;
            """)
            rows = cur.fetchall()

    print(f"Enriched {len(rows)} alerts ({matched_count} matched known malicious IOCs!)\n")
    for rule_name, ip, sev, conf, cat in rows:
        print(f"  [{sev:<8}] conf={conf:<3} | {str(ip):<16} | {rule_name:<27} | {cat}")


if __name__ == "__main__":
    enrich_alerts()