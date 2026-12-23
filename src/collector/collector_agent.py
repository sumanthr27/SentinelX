import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

RAW_DIR = Path("data/raw")
OUTPUT_PATH = RAW_DIR / "collected_events.jsonl"

SOURCES: dict[str, str] = {
    "linux_auth": "linux_auth.log",
    "windows_security": "windows_security.jsonl",
    "app_events": "app_events.jsonl",
    "network_events": "network_events.jsonl",
}


class LogCollectorAgent:
    """Collects raw security logs and forwards event envelopes to a central sink."""

    def __init__(self, raw_dir: Path, sink: Callable[[dict], None]) -> None:
        self.raw_dir = raw_dir
        self.sink = sink

    def collect_all(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for source_type, filename in SOURCES.items():
            file_path = self.raw_dir / filename
            if not file_path.exists():
                counts[source_type] = 0
                continue
            counts[source_type] = self.collect_file(source_type, file_path)
        return counts

    def collect_file(self, source_type: str, file_path: Path) -> int:
        count = 0
        with file_path.open("r", encoding="utf-8") as f:
            for line in f:
                raw_line = line.strip()
                if not raw_line:
                    continue
                envelope = {
                    "event_id": str(uuid.uuid4()),
                    "collected_at": datetime.now(timezone.utc).isoformat(),
                    "source_type": source_type,
                    "source_file": file_path.name,
                    "raw_message": raw_line,
                }
                self.sink(envelope)
                count += 1
        return count


def run_collection() -> None:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT_PATH.open("w", encoding="utf-8") as out_file:
        def local_sink(event: dict) -> None:
            out_file.write(json.dumps(event) + "\n")

        agent = LogCollectorAgent(RAW_DIR, sink=local_sink)
        counts = agent.collect_all()

    total = sum(counts.values())
    print(f"Collected {total} total events -> {OUTPUT_PATH.resolve()}")
    for source_type, count in counts.items():
        print(f"  {source_type:<18}: {count}")


if __name__ == "__main__":
    run_collection()