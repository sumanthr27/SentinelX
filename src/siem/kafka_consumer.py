import argparse
import json
import os

from dotenv import load_dotenv
from kafka import KafkaConsumer

from src.siem.db import get_connection, init_schema, insert_event
from src.siem.parser import normalize_event

TOPIC = "sentinelx.raw.events"
GROUP_ID = "sentinelx-siem-parser"


def consume_to_postgres(continuous: bool = False) -> None:
    load_dotenv()
    bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")

    consumer = KafkaConsumer(
        TOPIC,
        bootstrap_servers=bootstrap,
        group_id=GROUP_ID,
        auto_offset_reset="earliest",
        enable_auto_commit=True,
        value_deserializer=lambda m: json.loads(m.decode("utf-8")),
        consumer_timeout_ms=float("inf") if continuous else 5000,
    )

    consumed = 0
    inserted = 0
    with get_connection() as conn:
        init_schema(conn)
        print(f"Listening on Kafka topic '{TOPIC}' ({bootstrap})...")
        try:
            for msg in consumer:
                normalized = normalize_event(msg.value)
                inserted += insert_event(conn, normalized)
                consumed += 1
                if consumed % 50 == 0:
                    conn.commit()
                    print(f"  streamed {consumed} events...")
        except KeyboardInterrupt:
            print("\nStopped by user.")
        finally:
            conn.commit()
            consumer.close()

        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM security_events;")
            total = cur.fetchone()[0]

    print(f"Done! Consumed {consumed} from Kafka, inserted {inserted} new (total in PostgreSQL: {total})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SentinelX Kafka -> Parser -> PostgreSQL consumer")
    parser.add_argument("--continuous", action="store_true", help="Keep running forever instead of stopping after 5s idle")
    args = parser.parse_args()
    consume_to_postgres(continuous=args.continuous)