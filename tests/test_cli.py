import json
from pathlib import Path
from typing import Any

from waf_log_audit import __version__
from waf_log_audit.cli import main, render_text


def write_log(path: Path) -> None:
    lines = [
        json.dumps({"uri": "/.env", "status": 200, "action": "allow", "method": "GET"}),
        json.dumps({"uri": "/index", "status": 200, "action": "allow"}),
        "bad",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_cli_json_and_min_severity(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "waf.jsonl"
    write_log(log)
    assert main([str(log), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["events"] == 2
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["errors"] == []
    assert payload["summary"]["by_severity"]["medium"] == 1

    assert main([str(log), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert high["findings"] == []


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "waf.jsonl"
    write_log(log)
    assert main([str(log)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 2 event(s), 2 allowed, 0 blocked, 1 malformed line(s)." in text
    assert "Findings (1):" in text
    assert "[MEDIUM] allowed_sensitive_path" in text
    assert "examples=line 1: GET /.env (action=allow)" in text

    assert main([str(log), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.jsonl"
    clean.write_text(
        json.dumps({"uri": "/health", "status": 200, "action": "allow"}) + "\n", encoding="utf-8"
    )
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No suspicious WAF events found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.jsonl"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.jsonl")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "events": 0,
            "allowed": 0,
            "blocked": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No suspicious WAF events found." in render_text(result)
