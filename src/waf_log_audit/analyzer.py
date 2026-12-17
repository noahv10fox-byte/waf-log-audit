"""Heuristic checks for WAF event logs."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from waf_log_audit.parser import Event

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
BLOCKED_ACTIONS = {"block", "blocked", "deny", "denied", "drop", "reject"}
ATTACK_PATTERNS = (
    (
        "sqli",
        re.compile(
            r"(\bunion\b[\s+]*(?:all[\s+]*)?\bselect\b|\bsleep\s*\(|\bbenchmark\s*\()", re.I
        ),
    ),
    ("xss", re.compile(r"(<script\b|javascript\s*:|on(?:error|load|click)\s*=)", re.I)),
    ("traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini)", re.I)),
)
SENSITIVE_RE = re.compile(
    r"(/\.env(?:/|$)|/\.git(?:/|$)|/wp-admin|/wp-login\.php|/phpmyadmin|"
    r"/xmlrpc\.php|/actuator/|/server-status|/config\.json)",
    re.I,
)
SCANNER_TOKENS = (
    "sqlmap",
    "nikto",
    "nuclei",
    "nmap",
    "masscan",
    "dirbuster",
    "gobuster",
    "wpscan",
    "acunetix",
    "nessus",
)


def is_blocked(event: Event) -> bool:
    """Return True when the WAF action or status shows a blocked request."""

    return event.action in BLOCKED_ACTIONS or event.status in {403, 406, 429}


def attack_kinds(uri: str) -> list[str]:
    """Return attack categories that match the decoded URI."""

    decoded = unquote(uri)
    return [name for name, pattern in ATTACK_PATTERNS if pattern.search(decoded)]


def analyze(events: list[Event], min_severity: str = "low") -> dict[str, Any]:
    """Analyze WAF events and return a JSON-ready report."""

    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}

    def hit(rule: str, event: Event, detail: str = "") -> None:
        counts[rule] = counts.get(rule, 0) + 1
        bucket = examples.setdefault(rule, [])
        if len(bucket) < 3:
            rendered = f"line {event.line}: {event.method} {event.uri} {detail}".strip()
            bucket.append(rendered)

    allowed = 0
    for event in events:
        blocked = is_blocked(event)
        if not blocked:
            allowed += 1
        attacks = attack_kinds(event.uri)
        if attacks and not blocked:
            hit("allowed_attack", event, f"(action={event.action}, kinds={','.join(attacks)})")
        if attacks and blocked:
            hit("blocked_attack", event, f"(kind={attacks[0]}, rule={event.rule_id})")
        if SENSITIVE_RE.search(unquote(event.uri)):
            if blocked:
                hit("sensitive_path_probe", event, f"(action={event.action})")
            else:
                hit("allowed_sensitive_path", event, f"(action={event.action})")
        lowered_agent = event.user_agent.lower()
        if any(token in lowered_agent for token in SCANNER_TOKENS):
            hit("scanner_user_agent", event, f"(agent={event.user_agent[:80]})")
        if event.status >= 500:
            hit("server_error_response", event, f"(status={event.status})")

    meta = {
        "allowed_attack": ("high", "attack pattern was not blocked"),
        "blocked_attack": ("medium", "attack pattern was blocked"),
        "allowed_sensitive_path": ("medium", "sensitive path was not blocked"),
        "scanner_user_agent": ("medium", "known scanner user agent was seen"),
        "sensitive_path_probe": ("low", "sensitive path probe was blocked"),
        "server_error_response": ("low", "request returned a 5xx status"),
    }
    threshold = SEVERITY_RANK.get(min_severity, 2)
    findings: list[dict[str, Any]] = []
    for rule, count in counts.items():
        severity, message = meta[rule]
        if SEVERITY_RANK[severity] > threshold:
            continue
        findings.append(
            {
                "rule": rule,
                "severity": severity,
                "count": count,
                "examples": examples[rule],
                "message": message,
            }
        )
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"]))
    by_severity = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for item in findings:
        by_severity[item["severity"]] += 1
        by_rule[item["rule"]] = item["count"]
    return {
        "summary": {
            "files_scanned": 0,
            "events": len(events),
            "allowed": allowed,
            "blocked": len(events) - allowed,
            "malformed_lines": 0,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": findings,
    }
