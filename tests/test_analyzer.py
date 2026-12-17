import json
from typing import Any

from waf_log_audit.analyzer import analyze, attack_kinds, is_blocked
from waf_log_audit.parser import parse_text


def run(lines: list[dict[str, Any]], min_severity: str = "low") -> dict[str, Any]:
    text = "\n".join(json.dumps(line) for line in lines) + "\n"
    return analyze(parse_text(text).events, min_severity=min_severity)


def test_detects_all_event_rules() -> None:
    events = [
        {"uri": "/search?q=1%27%20union%20select%201--", "status": 200, "action": "allow"},
        {
            "uri": "/x?q=<script>alert(1)</script>",
            "status": 403,
            "action": "block",
            "rule_id": "941100",
        },
        {"uri": "/files/../../etc/passwd", "status": 200, "action": "allow"},
        {"uri": "/.env", "status": 404, "action": "allow"},
        {"uri": "/.git/config", "status": 403, "action": "deny"},
        {"uri": "/index", "status": 200, "user_agent": "sqlmap/1.8"},
        {"uri": "/index", "status": 502, "action": "allow"},
        {"uri": "/index", "status": 200, "action": "allow"},
    ]
    result = run(events)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["allowed_attack"]["count"] == 2
    assert rules["allowed_attack"]["severity"] == "high"
    assert rules["blocked_attack"]["count"] == 1
    assert rules["sensitive_path_probe"]["count"] == 1
    assert rules["allowed_sensitive_path"]["count"] == 1
    assert rules["scanner_user_agent"]["count"] == 1
    assert rules["server_error_response"]["count"] == 1
    assert result["summary"]["events"] == 8
    assert result["summary"]["allowed"] == 6
    assert result["summary"]["blocked"] == 2
    assert result["findings"][0]["severity"] == "high"
    assert "kinds=sqli" in rules["allowed_attack"]["examples"][0]


def test_benign_events_and_severity_filter() -> None:
    benign = [
        {"uri": "/health", "status": 200, "action": "allow", "user_agent": "curl/8.0"},
        {"uri": "/api/items", "status": 429, "action": "rate_limit"},
    ]
    result = run(benign)
    assert result["findings"] == []
    assert result["summary"]["by_severity"] == {"high": 0, "medium": 0, "low": 0}

    high = run([{"uri": "/.env", "status": 200, "action": "allow"}], "high")
    assert high["findings"] == []
    medium = run(
        [
            {"uri": "/.env", "status": 200, "action": "allow"},
            {"uri": "/x", "status": 403, "action": "block"},
        ],
        "medium",
    )
    assert [item["rule"] for item in medium["findings"]] == ["allowed_sensitive_path"]

    low = run([{"uri": "/.env", "status": 403, "action": "block"}])
    assert [item["rule"] for item in low["findings"]] == ["sensitive_path_probe"]


def test_helpers_and_encoded_attacks() -> None:
    assert attack_kinds("/a?x=%3Cscript%3E") == ["xss"]
    assert attack_kinds("/a?x=javascript:alert(1)") == ["xss"]
    assert attack_kinds("/a?x=..%2F..%2Fetc%2Fpasswd") == ["traversal"]
    assert attack_kinds("/a?x=1%20or%20sleep(5)") == ["sqli"]
    assert attack_kinds("/plain") == []
    events = parse_text(json.dumps({"uri": "/x", "status": 406}) + "\n").events
    assert is_blocked(events[0]) is True
    direct = analyze(events)
    assert direct["summary"]["blocked"] == 1
    assert analyze([])["findings"] == []
