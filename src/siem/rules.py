import json
import uuid
from pathlib import Path

import psycopg

from src.siem.db import get_connection

ALERTS_SCHEMA_PATH = Path("src/siem/alerts_schema.sql")

INSERT_ALERT_SQL = """
INSERT INTO alerts (
    alert_id, fingerprint, rule_name, severity, src_ip, username, host,
    event_count, first_seen, last_seen, description, evidence_event_ids
) VALUES (
    %s, %s, %s, %s, %s, %s, %s,
    %s, %s, %s, %s, %s::jsonb
)
ON CONFLICT (fingerprint) DO NOTHING;
"""


def init_alerts_schema(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        cur.execute(ALERTS_SCHEMA_PATH.read_text(encoding="utf-8"))
    conn.commit()


def _save_alert(
    conn: psycopg.Connection,
    rule_name: str,
    severity: str,
    src_ip: str | None,
    username: str | None,
    host: str | None,
    event_count: int,
    first_seen,
    last_seen,
    description: str,
    evidence_ids: list[str],
) -> int:
    fingerprint = f"{rule_name}|{src_ip or ''}|{username or ''}|{host or ''}"
    with conn.cursor() as cur:
        cur.execute(
            INSERT_ALERT_SQL,
            (
                str(uuid.uuid4()),
                fingerprint,
                rule_name,
                severity,
                src_ip,
                username,
                host,
                event_count,
                first_seen,
                last_seen,
                description,
                json.dumps(evidence_ids),
            ),
        )
        return cur.rowcount


def rule_ssh_brute_force(conn: psycopg.Connection) -> int:
    sql = """
    SELECT
        src_ip, username, host,
        COUNT(*) AS cnt,
        MIN(timestamp) AS first_seen,
        MAX(timestamp) AS last_seen,
        ARRAY_AGG(event_id::text ORDER BY timestamp) AS evidence_ids
    FROM security_events
    WHERE event_type = 'ssh_login' AND status = 'failure'
    GROUP BY src_ip, username, host
    HAVING COUNT(*) >= 5;
    """
    inserted = 0
    with conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    for src_ip, username, host, cnt, first_seen, last_seen, evidence_ids in rows:
        inserted += _save_alert(
            conn, "ssh_brute_force", "High", src_ip, username, host, cnt,
            first_seen, last_seen,
            f"Detected {cnt} failed SSH logins for '{username}' on {host} from {src_ip}.",
            evidence_ids,
        )
    return inserted


def rule_windows_brute_force(conn: psycopg.Connection) -> int:
    sql = """
    SELECT
        src_ip, username, host,
        COUNT(*) AS cnt,
        MIN(timestamp) AS first_seen,
        MAX(timestamp) AS last_seen,
        ARRAY_AGG(event_id::text ORDER BY timestamp) AS evidence_ids
    FROM security_events
    WHERE event_type = 'windows_logon'
      AND event_id_code = 4625
      AND status = 'failure'
    GROUP BY src_ip, username, host
    HAVING COUNT(*) >= 5;
    """
    inserted = 0
    with conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    for src_ip, username, host, cnt, first_seen, last_seen, evidence_ids in rows:
        inserted += _save_alert(
            conn, "windows_brute_force", "High", src_ip, username, host, cnt,
            first_seen, last_seen,
            f"Detected {cnt} failed Windows logons (4625) for '{username}' on {host} from {src_ip}.",
            evidence_ids,
        )
    return inserted


def rule_brute_force_then_success(conn: psycopg.Connection) -> int:
    sql = """
    WITH failed AS (
        SELECT
            src_ip, username, host,
            COUNT(*) AS fail_count,
            MIN(timestamp) AS first_fail,
            MAX(timestamp) AS last_fail,
            ARRAY_AGG(event_id::text ORDER BY timestamp) AS fail_ids
        FROM security_events
        WHERE event_type IN ('ssh_login', 'windows_logon')
          AND status = 'failure'
        GROUP BY src_ip, username, host
        HAVING COUNT(*) >= 5
    )
    SELECT DISTINCT ON (f.src_ip, f.username, f.host)
        f.src_ip, f.username, f.host,
        f.fail_count, f.first_fail, s.timestamp,
        f.fail_ids || ARRAY[s.event_id::text] AS evidence_ids
    FROM failed f
    JOIN security_events s
      ON s.src_ip = f.src_ip
     AND s.username = f.username
     AND s.host = f.host
     AND s.event_type IN ('ssh_login', 'windows_logon')
     AND s.status = 'success'
     AND s.timestamp > f.first_fail
     AND s.timestamp <= f.last_fail + INTERVAL '15 minutes'
    ORDER BY f.src_ip, f.username, f.host, s.timestamp ASC;
    """
    inserted = 0
    with conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    for src_ip, username, host, fail_count, first_fail, success_ts, evidence_ids in rows:
        inserted += _save_alert(
            conn, "brute_force_then_success", "Critical", src_ip, username, host,
            fail_count + 1, first_fail, success_ts,
            f"Possible compromise: {fail_count} failed logins followed by SUCCESS for '{username}' on {host} from {src_ip}.",
            evidence_ids,
        )
    return inserted


def rule_privilege_escalation(conn: psycopg.Connection) -> int:
    sql = """
    SELECT
        src_ip, username, host, event_type,
        COUNT(*) AS cnt,
        MIN(timestamp) AS first_seen,
        MAX(timestamp) AS last_seen,
        ARRAY_AGG(event_id::text ORDER BY timestamp) AS evidence_ids,
        MAX(message) AS sample_msg
    FROM security_events
    WHERE event_type IN ('sudo_command', 'windows_special_priv')
    GROUP BY src_ip, username, host, event_type;
    """
    inserted = 0
    with conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    for src_ip, username, host, event_type, cnt, first_seen, last_seen, evidence_ids, sample_msg in rows:
        inserted += _save_alert(
            conn, "privilege_escalation", "High", src_ip, username, host, cnt,
            first_seen, last_seen,
            f"Privilege escalation indicator ({event_type}) for '{username}' on {host}: {sample_msg}",
            evidence_ids,
        )
    return inserted


def rule_off_hours_admin_export(conn: psycopg.Connection) -> int:
    sql = """
    SELECT
        src_ip, username, host,
        COUNT(*) AS cnt,
        MIN(timestamp) AS first_seen,
        MAX(timestamp) AS last_seen,
        ARRAY_AGG(event_id::text ORDER BY timestamp) AS evidence_ids,
        MAX(message) AS sample_msg
    FROM security_events
    WHERE event_type = 'app_event'
      AND action = 'data_export'
      AND EXTRACT(HOUR FROM timestamp AT TIME ZONE 'UTC') BETWEEN 0 AND 5
    GROUP BY src_ip, username, host;
    """
    inserted = 0
    with conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    for src_ip, username, host, cnt, first_seen, last_seen, evidence_ids, sample_msg in rows:
        inserted += _save_alert(
            conn, "off_hours_admin_export", "High", src_ip, username, host, cnt,
            first_seen, last_seen,
            f"Off-hours data export by '{username}' on {host} from {src_ip} ({sample_msg}).",
            evidence_ids,
        )
    return inserted


def rule_abnormal_outbound_transfer(conn: psycopg.Connection) -> int:
    sql = """
    SELECT
        src_ip, dst_ip, dst_port,
        COUNT(*) AS cnt,
        SUM(bytes_sent) AS total_bytes,
        MIN(timestamp) AS first_seen,
        MAX(timestamp) AS last_seen,
        ARRAY_AGG(event_id::text ORDER BY timestamp) AS evidence_ids
    FROM security_events
    WHERE event_type = 'network_flow'
      AND bytes_sent >= 500000
    GROUP BY src_ip, dst_ip, dst_port;
    """
    inserted = 0
    with conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    for src_ip, dst_ip, dst_port, cnt, total_bytes, first_seen, last_seen, evidence_ids in rows:
        mb = total_bytes / (1024 * 1024)
        inserted += _save_alert(
            conn, "abnormal_outbound_transfer", "Medium", src_ip, None, dst_ip, cnt,
            first_seen, last_seen,
            f"Abnormal outbound traffic: {cnt} flows ({mb:.2f} MB) from {src_ip} to {dst_ip}:{dst_port}.",
            evidence_ids,
        )
    return inserted


def rule_account_compromise_chain(conn: psycopg.Connection) -> int:
    sql = """
    WITH brute AS (
        SELECT
            host, username, src_ip,
            COUNT(*) AS fail_count,
            MIN(timestamp) AS first_fail,
            ARRAY_AGG(event_id::text ORDER BY timestamp) AS fail_ids
        FROM security_events
        WHERE event_type IN ('ssh_login', 'windows_logon')
          AND status = 'failure'
        GROUP BY host, username, src_ip
        HAVING COUNT(*) >= 5
    ),
    priv AS (
        SELECT
            host, username,
            event_id::text AS priv_id,
            event_type AS priv_type,
            timestamp AS priv_ts
        FROM security_events
        WHERE event_type IN ('sudo_command', 'windows_special_priv')
    )
    SELECT DISTINCT ON (b.host, b.username, b.src_ip)
        b.src_ip, b.username, b.host,
        b.fail_count + 1 AS total_events,
        b.first_fail, p.priv_ts, p.priv_type,
        b.fail_ids || ARRAY[p.priv_id] AS evidence_ids
    FROM brute b
    JOIN priv p
      ON p.host = b.host
     AND p.username = b.username
     AND p.priv_ts > b.first_fail
     AND p.priv_ts <= b.first_fail + INTERVAL '30 minutes'
    ORDER BY b.host, b.username, b.src_ip, p.priv_ts ASC;
    """
    inserted = 0
    with conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    for src_ip, username, host, total_events, first_fail, priv_ts, priv_type, evidence_ids in rows:
        inserted += _save_alert(
            conn, "account_compromise_chain", "Critical", src_ip, username, host,
            total_events, first_fail, priv_ts,
            f"Full attack chain on {host}: brute-force from {src_ip} followed by {priv_type} for '{username}'.",
            evidence_ids,
        )
    return inserted


ALL_RULES = [
    rule_ssh_brute_force,
    rule_windows_brute_force,
    rule_brute_force_then_success,
    rule_privilege_escalation,
    rule_off_hours_admin_export,
    rule_abnormal_outbound_transfer,
    rule_account_compromise_chain,
]


def run_all_rules() -> None:
    new_total = 0
    with get_connection() as conn:
        init_alerts_schema(conn)
        for rule_fn in ALL_RULES:
            count = rule_fn(conn)
            new_total += count
        conn.commit()

        with conn.cursor() as cur:
            cur.execute("""
                SELECT severity, rule_name, host, username, src_ip, event_count, description
                FROM alerts
                ORDER BY
                    CASE severity
                        WHEN 'Critical' THEN 1
                        WHEN 'High' THEN 2
                        WHEN 'Medium' THEN 3
                        ELSE 4
                    END,
                    rule_name;
            """)
            alerts = cur.fetchall()

    print(f"Rules finished: {new_total} new alerts created (total in PostgreSQL: {len(alerts)})\n")
    for severity, rule_name, host, username, src_ip, event_count, description in alerts:
        print(f"[{severity:<8}] {rule_name:<27} | events={event_count:<2} | {description}")


if __name__ == "__main__":
    run_all_rules()