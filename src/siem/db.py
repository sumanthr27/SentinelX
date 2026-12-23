import json
import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv

SCHEMA_PATH = Path("src/siem/schema.sql")
NORMALIZED_PATH = Path("data/processed/normalized_events.jsonl")

INSERT_SQL = """
INSERT INTO security_events (
    event_id, timestamp, collected_at, source_type, host, username,
    src_ip, dst_ip, dst_port, event_type, event_id_code, action,
    status, bytes_sent, bytes_received, message, raw_message
) VALUES (
    %(event_id)s, %(timestamp)s, %(collected_at)s, %(source_type)s, %(host)s, %(username)s,
    %(src_ip)s, %(dst_ip)s, %(dst_port)s, %(event_type)s, %(event_id_code)s, %(action)s,
    %(status)s, %(bytes_sent)s, %(bytes_received)s, %(message)s, %(raw_message)s
)
ON CONFLICT (event_id) DO NOTHING;
"""


def get_connection() -> psycopg.Connection:
    load_dotenv()
    db_url = os.getenv("DATABASE_URL")
    if not db_url:
        raise ValueError("DATABASE_URL is missing. Check your root .env file.")
    return psycopg.connect(db_url)


def init_schema(conn: psycopg.Connection) -> None:
    sql = SCHEMA_PATH.read_text(encoding="utf-8")
    with conn.cursor() as cur:
        cur.execute(sql)
    conn.commit()


def insert_event(conn: psycopg.Connection, event: dict) -> int:
    with conn.cursor() as cur:
        cur.execute(INSERT_SQL, event)
        return cur.rowcount


def load_normalized_file(path: Path = NORMALIZED_PATH) -> None:
    inserted = 0
    with get_connection() as conn:
        init_schema(conn)
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                inserted += insert_event(conn, json.loads(line))
        conn.commit()

        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM security_events;")
            total = cur.fetchone()[0]

            cur.execute("""
                SELECT src_ip, event_type, COUNT(*) AS failed_attempts
                FROM security_events
                WHERE status = 'failure'
                GROUP BY src_ip, event_type
                ORDER BY failed_attempts DESC
                LIMIT 5;
            """)
            top_failures = cur.fetchall()

    print(f"Inserted {inserted} new events (total in PostgreSQL: {total})")
    print("\nTop failed login sources (SQL check):")
    for src_ip, event_type, count in top_failures:
        print(f"  {src_ip:<18} | {event_type:<15} | {count} failures")


if __name__ == "__main__":
    load_normalized_file()