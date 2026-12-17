import json

from waf_log_audit.parser import ParsedWaf, merge, parse_text


def test_parse_valid_events_and_defaults() -> None:
    lines = [
        json.dumps(
            {
                "client_ip": "192.0.2.10",
                "method": "get",
                "uri": "/search?q=1",
                "action": "ALLOW",
                "status": 200,
                "rule_id": 942100,
                "user_agent": "Mozilla/5.0",
            }
        ),
        json.dumps({"uri": "/admin", "status": 403}),
    ]
    parsed = parse_text("\n".join(lines) + "\n\n", source="waf.jsonl")
    assert len(parsed.events) == 2
    first, second = parsed.events
    assert (first.client_ip, first.method, first.action, first.rule_id) == (
        "192.0.2.10",
        "GET",
        "allow",
        "942100",
    )
    assert first.user_agent == "Mozilla/5.0"
    assert (second.client_ip, second.method, second.action, second.rule_id) == (
        "unknown",
        "",
        "unknown",
        "none",
    )
    assert second.user_agent == ""
    assert parsed.malformed_lines == []


def test_parse_malformed_lines() -> None:
    text = "\n".join(
        [
            "not json",
            "[1, 2]",
            json.dumps({"uri": "   ", "status": 200}),
            json.dumps({"uri": "/a", "status": "200"}),
            json.dumps({"uri": "/a", "status": True}),
            json.dumps({"uri": "/ok", "status": 200}),
        ]
    )
    parsed = parse_text(text, source="bad.jsonl")
    assert len(parsed.events) == 1
    assert [line for _, line, _ in parsed.malformed_lines] == [1, 2, 3, 4, 5]
    assert parsed.malformed_lines[0][0] == "bad.jsonl"


def test_merge_empty_and_non_scalar_fields() -> None:
    target = ParsedWaf()
    merge(target, parse_text(json.dumps({"uri": "/x", "client_ip": {"a": 1}}) + "\n", source="a"))
    merge(target, parse_text("bad\n", source="b"))
    assert target.events[0].client_ip == "unknown"
    assert target.malformed_lines == [("b", 1, "bad")]
    assert parse_text(" \n\n").events == []
