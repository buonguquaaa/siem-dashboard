"""Normalizer, parser and severity tests."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from app.engine import parsers
from app.engine.normalizer import NormalizationError, normalize, shannon_entropy
from app.engine.timeutil import parse_timestamp

AUTH_LINES = {
    "Mar  5 10:22:01 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.7 port 51122 ssh2":
        ("login_failure", "admin", "203.0.113.7", "failure"),
    "Mar  5 10:22:09 web01 sshd[2211]: Failed password for root from 203.0.113.7 port 51130 ssh2":
        ("login_failure", "root", "203.0.113.7", "failure"),
    "Mar  5 10:23:00 web01 sshd[2299]: Accepted password for deploy from 203.0.113.7 port 51190 ssh2":
        ("login_success", "deploy", "203.0.113.7", "success"),
    "Mar  5 10:23:00 web01 sshd[2299]: Accepted publickey for ops from 10.0.1.5 port 40022 ssh2: RSA SHA256:abc":
        ("login_success", "ops", "10.0.1.5", "success"),
    "Mar  5 10:21:58 web01 sshd[2210]: Invalid user oracle from 198.51.100.23 port 40000":
        ("invalid_user", "oracle", "198.51.100.23", "failure"),
    "Mar  5 10:25:12 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash":
        ("privilege_escalation", "deploy", None, "success"),
    "2026-12-03T21:02:33.125214+00:00 web01 sudo:   deploy : PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow":
        ("privilege_escalation", "deploy", None, "success"),  # no TTY= when run over `ssh host cmd`
    "Mar  5 10:25:12 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=www-data ; COMMAND=/usr/bin/id":
        ("sudo_command", "deploy", None, "success"),
    "Mar  5 10:25:30 web01 su[3000]: pam_unix(su-l:session): session opened for user root(uid=0) by deploy(uid=1001)":
        ("privilege_escalation", "deploy", None, "success"),
    "Mar  5 10:26:00 web01 useradd[3100]: new user: name=backdoor, UID=1002, GID=1002, home=/home/backdoor":
        ("account_created", "backdoor", None, None),
    "Mar  5 10:20:00 web01 sshd[2000]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
    "tty=ssh ruser= rhost=203.0.113.7  user=root": ("login_failure", "root", "203.0.113.7", "failure"),
    "2026-03-05T10:22:01.123456+00:00 web02 sshd[1]: Failed password for alice from 192.0.2.1 port 1 ssh2":
        ("login_failure", "alice", "192.0.2.1", "failure"),
}


@pytest.mark.parametrize("line,expected", list(AUTH_LINES.items()))
def test_auth_log_lines(line, expected):
    etype, user, ip, action = expected
    e = normalize(line, "auth", default_year=2026)
    assert e.event_type == etype
    assert e.username == user
    assert e.source_ip == ip
    assert e.action == action
    assert e.hostname in {"web01", "web02"}
    assert e.raw_message == line
    assert e.timestamp.year == 2026 and e.timestamp.tzinfo is not None


def test_auth_mitre_and_severity():
    e = normalize("Mar  5 10:22:09 web01 sshd[2211]: Failed password for root from 203.0.113.7 port 51130 ssh2",
                  "auth", default_year=2026)
    assert e.mitre_technique == "T1110" and e.mitre_tactic == "Credential Access"
    assert e.severity == "medium"  # privileged account targeted
    assert e.dest_port == 22
    e2 = normalize("Mar  5 10:25:12 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; "
                   "COMMAND=/bin/bash", "auth", default_year=2026)
    assert e2.severity == "high" and e2.mitre_technique == "T1548.003"
    assert e2.normalized["command"] == "/bin/bash"


def test_auth_dict_with_raw_message_is_parsed():
    e = normalize({"message": "Failed password for bob from 1.2.3.4 port 22 ssh2", "hostname": "h1",
                   "timestamp": "2026-01-01T00:00:00Z"}, "auth")
    assert e.event_type == "login_failure" and e.username == "bob" and e.source_ip == "1.2.3.4"


def test_auth_explicit_fields_win():
    e = normalize({"event_type": "login_failure", "username": "x", "src_ip": "1.1.1.1", "mitre_technique": "T9999"},
                  "auth")
    assert e.event_type == "login_failure" and e.mitre_technique == "T9999" and e.source_ip == "1.1.1.1"


EVE_ALERT = {
    "timestamp": "2026-03-05T10:30:00.123456+0000", "flow_id": 123, "in_iface": "eth0", "event_type": "alert",
    "src_ip": "10.0.0.15", "src_port": 49152, "dest_ip": "185.100.87.1", "dest_port": 443, "proto": "TCP",
    "alert": {"action": "allowed", "gid": 1, "signature_id": 2027865, "rev": 3,
              "signature": "ET MALWARE Cobalt Strike Beacon Observed", "category": "A Network Trojan was detected",
              "severity": 1, "metadata": {"mitre_technique_id": ["T1071"], "mitre_tactic_name": ["command_and_control"]}},
}


def test_suricata_alert():
    e = normalize(EVE_ALERT, "ids")
    assert e.event_type == "ids_alert"
    assert e.source_ip == "10.0.0.15" and e.dest_port == 443 and e.protocol == "tcp"
    assert e.mitre_technique == "T1071" and e.mitre_tactic == "Command And Control"
    assert e.severity == "critical"  # cobalt strike keyword
    assert e.normalized["signature_id"] == 2027865
    assert e.timestamp == datetime(2026, 3, 5, 10, 30, 0, 123456, tzinfo=timezone.utc)


def test_suricata_alert_keyword_mitre_and_priority():
    rec = json.loads(json.dumps(EVE_ALERT))
    rec["alert"].update(signature="ET SCAN Nmap Scripting Engine User-Agent Detected", severity=2, metadata={})
    e = normalize(rec, "ids")
    assert e.mitre_technique == "T1046" and e.severity == "medium"


def test_suricata_dns_tunnel_detection():
    rec = {"timestamp": "2026-03-05T10:30:00+0000", "flow_id": 1, "event_type": "dns", "src_ip": "10.0.0.20",
           "src_port": 5353, "dest_ip": "8.8.8.8", "dest_port": 53, "proto": "UDP",
           "dns": {"type": "query", "rrname": "aGVsbG8gd29ybGQgdGhpcyBpcyBleGZpbHRyYXRlZCBkYXRh.t.evil-c2.net",
                   "rrtype": "TXT"}}
    e = normalize(rec, "ids")
    assert e.event_type == "dns_query"
    assert "dns_tunnel_suspect" in e.tags
    assert e.normalized["base_domain"] == "evil-c2.net"
    assert e.severity == "high"


def test_iter_eve_json_ndjson_and_array():
    nd = json.dumps(EVE_ALERT) + "\n\nnot json\n" + json.dumps(EVE_ALERT)
    assert len(list(parsers.iter_eve_json(nd))) == 2
    assert len(list(parsers.iter_eve_json(json.dumps([EVE_ALERT])))) == 1


def test_firewall_dict_and_iptables():
    e = normalize({"src_ip": "6.6.6.6", "dst_ip": "10.0.0.1", "dst_port": "3389", "action": "DROP", "proto": "tcp"},
                  "firewall")
    assert e.action == "deny" and e.event_type == "connection_denied" and e.dest_port == 3389
    line = ("Mar  5 10:00:00 fw01 kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=45.33.32.156 DST=10.0.0.1 LEN=44 "
            "TTL=50 PROTO=TCP SPT=54321 DPT=23 WINDOW=1024")
    e2 = normalize(line, "firewall", default_year=2026)
    assert (e2.source_ip, e2.dest_port, e2.action, e2.protocol) == ("45.33.32.156", 23, "deny", "tcp")
    with pytest.raises(NormalizationError):
        normalize("garbage line", "firewall")


def test_endpoint_detections():
    e = normalize({"hostname": "WS-01", "user": "jdoe", "process_name": "powershell.exe",
                   "parent_process": "WINWORD.EXE",
                   "command_line": "powershell.exe -NoP -W Hidden -enc SQBFAFgA"}, "endpoint")
    assert e.event_type == "malicious_attachment_opened"
    assert "office_child_process" in e.tags and "encoded_powershell" in e.tags
    assert e.severity == "high" and e.mitre_technique == "T1566.001"

    e2 = normalize({"command_line": 'schtasks /create /tn "Updater" /tr C:\\temp\\a.exe /sc minute'}, "endpoint")
    assert e2.event_type == "scheduled_task_created" and e2.mitre_technique == "T1053"

    e3 = normalize({"command_line": "(crontab -l; echo '* * * * * /tmp/.x') | crontab -"}, "endpoint")
    assert e3.event_type == "scheduled_task_created"


def test_dns_and_entropy():
    e = normalize({"src_ip": "10.0.0.9", "query": "www.google.com", "query_type": "A"}, "dns")
    assert e.event_type == "dns_query" and e.severity == "info" and "dns_tunnel_suspect" not in e.tags
    long_q = "x7f9a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f.data.exfil.example"
    e2 = normalize({"src_ip": "10.0.0.9", "query": long_q, "query_type": "TXT"}, "dns")
    assert "dns_tunnel_suspect" in e2.tags and e2.mitre_technique == "T1071.004"
    assert shannon_entropy("aaaa") == 0 and shannon_entropy("abcd") == 2.0


def test_proxy():
    e = normalize({"src_ip": "10.0.0.3", "url": "http://login-micros0ft.com/owa", "category": "phishing",
                   "method": "GET", "status_code": 200}, "proxy")
    assert e.event_type == "phishing_url_access" and e.normalized["domain"] == "login-micros0ft.com"
    assert e.severity == "high"


def test_generic_and_unknown_source():
    e = normalize({"foo": "bar", "src": "1.2.3.4"}, "generic")
    assert e.event_type == "generic_event" and e.source_ip == "1.2.3.4" and e.normalized["foo"] == "bar"
    with pytest.raises(NormalizationError):
        normalize({}, "mainframe")


def test_explicit_severity_floor():
    e = normalize({"event_type": "process_create", "severity": "critical"}, "endpoint")
    assert e.severity == "critical"


def test_invalid_port_dropped():
    e = normalize({"src_ip": "1.1.1.1", "dst_port": 99999}, "firewall")
    assert e.dest_port is None


@pytest.mark.parametrize("value", [
    "2026-03-05T10:30:00Z", "2026-03-05T10:30:00.000+0000", 1772706600, 1772706600000, "2026-03-05 10:30:00",
])
def test_parse_timestamp_variants(value):
    assert parse_timestamp(value) == datetime(2026, 3, 5, 10, 30, tzinfo=timezone.utc)


def test_detect_file_format():
    assert parsers.detect_file_format("eve.json", json.dumps(EVE_ALERT)) == "eve_json"
    assert parsers.detect_file_format("auth.log", "Mar  5 10:22:01 web01 sshd[1]: x") == "auth_log"
    assert parsers.detect_file_format("fw.log", "kernel: SRC=1.1.1.1 DST=2.2.2.2 DPT=1") == "iptables"
