import json
from src.siem.parser import normalize_event


def _envelope(source_type: str, raw_message: str) -> dict:
    return {
        "event_id": "11111111-1111-1111-1111-111111111111",
        "collected_at": "2026-12-26T10:00:00+00:00",
        "source_type": source_type,
        "source_file": "test.log",
        "raw_message": raw_message,
    }


def test_parse_linux_ssh_failure():
    raw = "Dec 23 10:15:30 web-srv-01 sshd[3200]: Failed password for admin from 185.220.101.45 port 50000 ssh2"
    ev = normalize_event(_envelope("linux_auth", raw))
    assert ev["event_type"] == "ssh_login"
    assert ev["status"] == "failure"
    assert ev["username"] == "admin"
    assert ev["src_ip"] == "185.220.101.45"
    assert ev["host"] == "web-srv-01"


def test_parse_linux_sudo_privesc():
    raw = "Dec 23 10:16:30 web-srv-01 sudo: admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash"
    ev = normalize_event(_envelope("linux_auth", raw))
    assert ev["event_type"] == "sudo_command"
    assert ev["action"] == "privilege_escalation"
    assert ev["username"] == "admin"


def test_parse_windows_4625_failure():
    raw = json.dumps({
        "timestamp": "2026-12-26T10:05:00+00:00",
        "host": "DC-01",
        "event_id": 4625,
        "username": "administrator",
        "src_ip": "45.155.205.233",
        "status": "Failure",
        "message": "An account failed to log on.",
    })
    ev = normalize_event(_envelope("windows_security", raw))
    assert ev["event_type"] == "windows_logon"
    assert ev["event_id_code"] == 4625
    assert ev["status"] == "failure"


def test_parse_network_flow():
    raw = json.dumps({
        "timestamp": "2026-12-26T10:10:00+00:00",
        "src_ip": "10.0.1.24",
        "dst_ip": "194.26.135.80",
        "dst_port": 4444,
        "protocol": "TCP",
        "bytes_sent": 900000,
        "bytes_received": 2000,
        "action": "ALLOW",
    })
    ev = normalize_event(_envelope("network_events", raw))
    assert ev["event_type"] == "network_flow"
    assert ev["dst_port"] == 4444
    assert ev["bytes_sent"] == 900000
