"""Parse newline-delimited JSON WAF event logs."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Event:
    """One WAF event."""

    source: str
    line: int
    client_ip: str
    method: str
    uri: str
    action: str
    status: int
    rule_id: str
    user_agent: str


@dataclass
class ParsedWaf:
    """Events and malformed lines from one or more files."""

    events: list[Event] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return ""
    if isinstance(value, (str, int)):
        return str(value)
    return ""


def parse_text(text: str, source: str = "<stdin>") -> ParsedWaf:
    """Parse JSON objects, one per non-empty line."""

    parsed = ParsedWaf()
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        if not isinstance(payload, dict):
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        uri = _as_text(payload.get("uri")).strip()
        raw_status = payload.get("status", 0)
        if not uri:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        if isinstance(raw_status, bool) or not isinstance(raw_status, int):
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        parsed.events.append(
            Event(
                source=source,
                line=number,
                client_ip=_as_text(payload.get("client_ip")) or "unknown",
                method=_as_text(payload.get("method")).upper(),
                uri=uri,
                action=_as_text(payload.get("action")).lower() or "unknown",
                status=raw_status,
                rule_id=_as_text(payload.get("rule_id")) or "none",
                user_agent=_as_text(payload.get("user_agent")),
            )
        )
    return parsed


def merge(parsed: ParsedWaf, other: ParsedWaf) -> None:
    """Append events and malformed lines from another parsed file."""

    parsed.events.extend(other.events)
    parsed.malformed_lines.extend(other.malformed_lines)
