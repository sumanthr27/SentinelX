
import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

RAW_DIR = Path("data/raw")

EMPLOYEES = [f"emp{i:03d}" for i in range(1, 51)] + ["alice", "bob", "charlie", "diana", "admin", "svc_backup"]
LINUX_HOSTS = ["web-srv-01", "app-srv-02", "db-srv-01"]
WINDOWS_HOSTS = ["WIN-HR-101", "WIN-FIN-204", "WIN-DEV-312", "DC-01"]
INTERNAL_IPS = [f"10.0.{subnet}.{host}" for subnet in (1, 2) for host in range(10, 60)]
EXTERNAL_NORMAL_IPS = ["198.51.100.12", "203.0.113.45", "192.0.2.88"]
# Simulated malicious IPs (we'll enrich them with Threat Intel in Week 5)
MALICIOUS_IPS = ["185.220.101.45", "45.155.205.233", "194.26.135.80"]


def iso_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def syslog_ts(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S")


def generate_logs(num_normal: int = 200, seed: int = 42) -> None:
    rng = random.Random(seed)
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    start_time = datetime.now(timezone.utc) - timedelta(hours=2)

    linux_lines: list[str] = []
    windows_events: list[dict] = []
    app_events: list[dict] = []
    network_events: list[dict] = []

    # 1. Normal background traffic across all 4 sources
    for i in range(num_normal):
        ts = start_time + timedelta(seconds=i * rng.randint(15, 45))
        user = rng.choice(EMPLOYEES)
        src_ip = rng.choice(INTERNAL_IPS)

        source = rng.choice(["linux", "windows", "app", "network"])
        if source == "linux":
            host = rng.choice(LINUX_HOSTS)
            port = rng.randint(40000, 65000)
            linux_lines.append(
                f"{syslog_ts(ts)} {host} sshd[{rng.randint(1000, 9999)}]: "
                f"Accepted password for {user} from {src_ip} port {port} ssh2"
            )
        elif source == "windows":
            host = rng.choice(WINDOWS_HOSTS)
            windows_events.append({
                "timestamp": iso_ts(ts),
                "host": host,
                "event_id": 4624,
                "channel": "Security",
                "username": user,
                "src_ip": src_ip,
                "logon_type": 3,
                "status": "Success",
                "message": "An account was successfully logged on.",
            })
        elif source == "app":
            app_events.append({
                "timestamp": iso_ts(ts),
                "service": rng.choice(["portal-api", "hr-app", "billing-svc"]),
                "username": user,
                "src_ip": src_ip,
                "endpoint": rng.choice(["/api/login", "/api/profile", "/api/reports"]),
                "method": rng.choice(["GET", "POST"]),
                "status_code": 200,
                "action": "request",
            })
        else:
            network_events.append({
                "timestamp": iso_ts(ts),
                "src_ip": src_ip,
                "dst_ip": rng.choice(EXTERNAL_NORMAL_IPS),
                "src_port": rng.randint(40000, 65000),
                "dst_port": rng.choice([80, 443, 53]),
                "protocol": rng.choice(["TCP", "UDP"]),
                "bytes_sent": rng.randint(200, 8000),
                "bytes_received": rng.randint(500, 25000),
                "action": "ALLOW",
            })

    # 2. Scenario: Brute-force login on Linux (12 rapid failures + 1 success)
    attack_ts = start_time + timedelta(minutes=30)
    attacker_ip = MALICIOUS_IPS[0]
    for j in range(12):
        ts = attack_ts + timedelta(seconds=j * 4)
        linux_lines.append(
            f"{syslog_ts(ts)} web-srv-01 sshd[{3200 + j}]: "
            f"Failed password for admin from {attacker_ip} port {50000 + j} ssh2"
        )
    linux_lines.append(
        f"{syslog_ts(attack_ts + timedelta(seconds=55))} web-srv-01 sshd[3299]: "
        f"Accepted password for admin from {attacker_ip} port 50099 ssh2"
    )

    # 3. Scenario: Privilege escalation on Linux after suspicious login
    priv_ts = attack_ts + timedelta(seconds=90)
    linux_lines.append(
        f"{syslog_ts(priv_ts)} web-srv-01 sudo: admin : TTY=pts/0 ; "
        f"PWD=/home/admin ; USER=root ; COMMAND=/bin/bash"
    )

    # 4. Scenario: Windows brute-force (Event 4625) + special privileges (Event 4672)
    win_ts = start_time + timedelta(minutes=55)
    win_attacker = MALICIOUS_IPS[1]
    for j in range(8):
        ts = win_ts + timedelta(seconds=j * 5)
        windows_events.append({
            "timestamp": iso_ts(ts),
            "host": "DC-01",
            "event_id": 4625,
            "channel": "Security",
            "username": "administrator",
            "src_ip": win_attacker,
            "logon_type": 10,
            "status": "Failure",
            "message": "An account failed to log on.",
        })
    windows_events.append({
        "timestamp": iso_ts(win_ts + timedelta(seconds=48)),
        "host": "DC-01",
        "event_id": 4624,
        "channel": "Security",
        "username": "administrator",
        "src_ip": win_attacker,
        "logon_type": 10,
        "status": "Success",
        "message": "An account was successfully logged on.",
    })
    windows_events.append({
        "timestamp": iso_ts(win_ts + timedelta(seconds=52)),
        "host": "DC-01",
        "event_id": 4672,
        "channel": "Security",
        "username": "administrator",
        "src_ip": win_attacker,
        "logon_type": 10,
        "status": "Success",
        "message": "Special privileges assigned to new logon.",
    })

    # 5. Scenario: Suspicious off-hours application login
    app_ts = (start_time + timedelta(minutes=70)).replace(hour=3, minute=14)
    app_events.append({
        "timestamp": iso_ts(app_ts),
        "service": "portal-api",
        "username": "diana",
        "src_ip": MALICIOUS_IPS[2],
        "endpoint": "/api/admin/export-users",
        "method": "GET",
        "status_code": 200,
        "action": "data_export",
    })

    # 6. Scenario: Abnormal outbound network traffic / malicious IP C2 beacon
    net_ts = start_time + timedelta(minutes=80)
    for j in range(5):
        network_events.append({
            "timestamp": iso_ts(net_ts + timedelta(seconds=j * 10)),
            "src_ip": "10.0.1.24",
            "dst_ip": MALICIOUS_IPS[2],
            "src_port": 54321 + j,
            "dst_port": 4444,
            "protocol": "TCP",
            "bytes_sent": rng.randint(500_000, 2_500_000),
            "bytes_received": rng.randint(1000, 5000),
            "action": "ALLOW",
        })

    # Write files
    (RAW_DIR / "linux_auth.log").write_text("\n".join(linux_lines) + "\n", encoding="utf-8")
    _write_jsonl(RAW_DIR / "windows_security.jsonl", windows_events)
    _write_jsonl(RAW_DIR / "app_events.jsonl", app_events)
    _write_jsonl(RAW_DIR / "network_events.jsonl", network_events)

    print(f"Generated raw logs in {RAW_DIR.resolve()}:")
    print(f"  linux_auth.log         : {len(linux_lines)} lines")
    print(f"  windows_security.jsonl : {len(windows_events)} events")
    print(f"  app_events.jsonl       : {len(app_events)} events")
    print(f"  network_events.jsonl   : {len(network_events)} events")


def _write_jsonl(path: Path, records: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SentinelX synthetic security log generator")
    parser.add_argument("--normal-count", type=int, default=200, help="Number of normal background events")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility")
    args = parser.parse_args()
    generate_logs(num_normal=args.normal_count, seed=args.seed)