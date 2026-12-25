import uuid
from collections import defaultdict

from src.siem.db import get_connection

CREATE_INCIDENT_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id       UUID PRIMARY KEY,
    group_key         TEXT UNIQUE NOT NULL,
    title             TEXT NOT NULL,
    severity          TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
    status            TEXT NOT NULL DEFAULT 'Open'
                      CHECK (status IN ('Open', 'Investigating', 'Resolved', 'False Positive')),
    primary_indicator TEXT,
    alert_count       INTEGER NOT NULL DEFAULT 0,
    first_seen        TIMESTAMPTZ,
    last_seen         TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id UUID NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    alert_id    UUID NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE IF NOT EXISTS incident_notes (
    note_id     UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    author      TEXT NOT NULL DEFAULT 'SOC Analyst',
    note        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""

SEVERITY_RANK = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4}


def generate_incidents() -> list[dict]:
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(CREATE_INCIDENT_TABLES_SQL)
            cur.execute("""
                SELECT
                    a.alert_id::text, a.rule_name, a.severity,
                    a.src_ip, a.host, a.username, a.first_seen, a.last_seen,
                    e.matched_ioc, e.category
                FROM alerts a
                LEFT JOIN alert_enrichments e ON e.alert_id = a.alert_id
                ORDER BY a.first_seen;
            """)
            rows = cur.fetchall()

            groups: dict[str, list[tuple]] = defaultdict(list)
            for row in rows:
                alert_id, rule_name, severity, src_ip, host, username, first_seen, last_seen, matched_ioc, category = row
                key = matched_ioc or src_ip or host or "unknown"
                groups[key].append(row)

            created: list[dict] = []
            for group_key, items in groups.items():
                top_sev = min((r[2] for r in items), key=lambda s: SEVERITY_RANK.get(s, 99))
                first_seen = min(r[6] for r in items if r[6] is not None)
                last_seen = max(r[7] for r in items if r[7] is not None)
                category = next((r[9] for r in items if r[9] and r[9] != "No IOC Match"), None)
                rules = sorted({r[1] for r in items})

                if category:
                    title = f"{category} activity from {group_key} ({', '.join(rules[:2])})"
                else:
                    title = f"Security incident on {group_key} ({', '.join(rules[:2])})"

                cur.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, group_key, title, severity, primary_indicator,
                        alert_count, first_seen, last_seen, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW())
                    ON CONFLICT (group_key) DO UPDATE SET
                        title       = EXCLUDED.title,
                        severity    = EXCLUDED.severity,
                        alert_count = EXCLUDED.alert_count,
                        first_seen  = EXCLUDED.first_seen,
                        last_seen   = EXCLUDED.last_seen,
                        updated_at  = NOW()
                    RETURNING incident_id::text, status;
                    """,
                    (str(uuid.uuid4()), group_key, title, top_sev, group_key, len(items), first_seen, last_seen),
                )
                incident_id, status = cur.fetchone()

                for r in items:
                    cur.execute(
                        """
                        INSERT INTO incident_alerts (incident_id, alert_id)
                        VALUES (%s, %s)
                        ON CONFLICT DO NOTHING;
                        """,
                        (incident_id, r[0]),
                    )

                created.append({
                    "incident_id": incident_id,
                    "group_key": group_key,
                    "severity": top_sev,
                    "status": status,
                    "alert_count": len(items),
                    "title": title,
                })
        conn.commit()
    return created


def get_incident_timeline(incident_id: str) -> list[dict]:
    sql = """
    SELECT DISTINCT
        s.event_id::text, s.timestamp, s.source_type, s.host, s.username,
        s.src_ip, s.event_type, s.status, s.message,
        COALESCE(m.risk_score, 0) AS risk_score
    FROM incident_alerts ia
    JOIN alerts a ON a.alert_id = ia.alert_id
    JOIN security_events s
      ON s.event_id IN (SELECT jsonb_array_elements_text(a.evidence_event_ids)::uuid)
    LEFT JOIN ml_predictions m ON m.event_id = s.event_id
    WHERE ia.incident_id = %s
    ORDER BY s.timestamp ASC;
    """
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (incident_id,))
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in rows]


if __name__ == "__main__":
    incidents = generate_incidents()
    incidents.sort(key=lambda x: SEVERITY_RANK.get(x["severity"], 99))
    print(f"Grouped alerts into {len(incidents)} incident tickets:\n")
    for inc in incidents:
        print(f"  [{inc['severity']:<8}] alerts={inc['alert_count']:<2} | {inc['status']:<10} | {inc['title']}")