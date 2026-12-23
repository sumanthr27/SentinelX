import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

INPUT_PATH = Path("data/raw/collected_events.jsonl")
OUTPUT_PATH = Path("data/processed/normalized_events.jsonl")

LINUX_SSH_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<result>Accepted|Failed)\s+password\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+\d+"
)

LINUX_SUDO_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sudo:\s+(?P<user>\S+)\s*:\s*.*?"
    r"USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)


def _base_event(envelope: dict) -> dict:
    return {
        "event_id": envelope["event_id"],
        "timestamp": envelope["collected_at"],
        "collected_at": envelope["collected_at"],
        "source_type": envelope["source_type"],
        "host": None,
        "username": None,
        "src_ip": None,
        "dst_ip": None,
        "dst_port": None,
        "event_type": "unknown",
        "event_id_code": None,
        "action": None,
        "status": "unknown",
        "bytes_sent": None,
        "bytes_received": None,
        "message": None,
        "raw_message": envelope["raw_message"],
    }


def _parse_syslog_ts(ts_str: str) -> str:
    year = datetime.now(timezone.utc).year
    dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc).isoformat()


def _parse_linux(envelope: dict, event: dict) -> dict:
    raw = envelope["raw_message"]

    match = LINUX_SSH_RE.match(raw)
    if match:
        result = match.group("result").lower()
        event.update({
            "timestamp": _parse_syslog_ts(match.group("ts")),
            "host": match.group("host"),
            "username": match.group("user"),
            "src_ip": match.group("ip"),
            "event_type": "ssh_login",
            "action": "login",
            "status": "success" if result == "accepted" else "failure",
            "message": f"SSH password {result} for {match.group('user')}",
        })
        return event

    match = LINUX_SUDO_RE.match(raw)
    if match:
        event.update({
            "timestamp": _parse_syslog_ts(match.group("ts")),
            "host": match.group("host"),
            "username": match.group("user"),
            "event_type": "sudo_command",
            "action": "privilege_escalation",
            "status": "success",
            "message": f"sudo as {match.group('target_user')}: {match.group('cmd').strip()}",
        })
        return event

    return event


def _parse_windows(envelope: dict, event: dict) -> dict:
    data = json.loads(envelope["raw_message"])
    code = data.get("event_id")
    if code == 4672:
        event_type, action = "windows_special_priv", "privilege_escalation"
    elif code in (4624, 4625):
        event_type, action = "windows_logon", "login"
    else:
        event_type, action = "windows_event", "event"

    event.update({
        "timestamp": data.get("timestamp", event["timestamp"]),
        "host": data.get("host"),
        "username": data.get("username"),
        "src_ip": data.get("src_ip"),
        "event_type": event_type,
        "event_id_code": code,
        "action": action,
        "status": str(data.get("status", "unknown")).lower(),
        "message": data.get("message"),
    })
    return event


def _parse_app(envelope: dict, event: dict) -> dict:
    data = json.loads(envelope["raw_message"])
    status_code = int(data.get("status_code", 0))
    event.update({
        "timestamp": data.get("timestamp", event["timestamp"]),
        "host": data.get("service"),
        "username": data.get("username"),
        "src_ip": data.get("src_ip"),
        "event_type": "app_event",
        "action": data.get("action"),
        "status": "success" if 200 <= status_code < 400 else "failure",
        "message": f"{data.get('method')} {data.get('endpoint')} -> {status_code}",
    })
    return event


def _parse_network(envelope: dict, event: dict) -> dict:
    data = json.loads(envelope["raw_message"])
    action = str(data.get("action", "UNKNOWN")).upper()
    event.update({
        "timestamp": data.get("timestamp", event["timestamp"]),
        "src_ip": data.get("src_ip"),
        "dst_ip": data.get("dst_ip"),
        "dst_port": data.get("dst_port"),
        "event_type": "network_flow",
        "action": action,
        "status": "allowed" if action == "ALLOW" else "blocked",
        "bytes_sent": data.get("bytes_sent"),
        "bytes_received": data.get("bytes_received"),
        "message": f"{data.get('protocol')} {data.get('src_ip')} -> {data.get('dst_ip')}:{data.get('dst_port')} ({action})",
    })
    return event


def normalize_event(envelope: dict) -> dict:
    """Parse a raw collector envelope into the unified SentinelX event schema."""
    event = _base_event(envelope)
    source = envelope["source_type"]
    if source == "linux_auth":
        return _parse_linux(envelope, event)
    if source == "windows_security":
        return _parse_windows(envelope, event)
    if source == "app_events":
        return _parse_app(envelope, event)
    if source == "network_events":
        return _parse_network(envelope, event)
    return event


def run_normalization() -> None:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    counts: Counter[str] = Counter()
    unknown = 0

    with INPUT_PATH.open("r", encoding="utf-8") as src, OUTPUT_PATH.open("w", encoding="utf-8") as dst:
        for line in src:
            line = line.strip()
            if not line:
                continue
            normalized = normalize_event(json.loads(line))
            dst.write(json.dumps(normalized) + "\n")
            counts[normalized["event_type"]] += 1
            if normalized["event_type"] == "unknown":
                unknown += 1

    total = sum(counts.values())
    print(f"Normalized {total} events -> {OUTPUT_PATH.resolve()}")
    for event_type, count in counts.most_common():
        print(f"  {event_type:<22}: {count}")
    if unknown:
        print(f"  WARNING: {unknown} unparsed events")


if __name__ == "__main__":
    run_normalization()