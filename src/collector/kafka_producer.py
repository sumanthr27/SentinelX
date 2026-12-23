import json
import os
from pathlib import Path

from dotenv import load_dotenv
from kafka import KafkaProducer

from src.collector.collector_agent import LogCollectorAgent

RAW_DIR = Path("data/raw")
TOPIC = "sentinelx.raw.events"


def stream_logs_to_kafka() -> None:
    load_dotenv()
    bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")

    producer = KafkaProducer(
        bootstrap_servers=bootstrap,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
    )

    def kafka_sink(event: dict) -> None:
        producer.send(TOPIC, value=event)

    agent = LogCollectorAgent(RAW_DIR, sink=kafka_sink)
    counts = agent.collect_all()
    producer.flush()
    producer.close()

    total = sum(counts.values())
    print(f"Published {total} events to Kafka topic '{TOPIC}' ({bootstrap}):")
    for source_type, count in counts.items():
        print(f"  {source_type:<18}: {count}")


if __name__ == "__main__":
    stream_logs_to_kafka()