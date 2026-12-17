# waf-log-audit

`waf-log-audit` is an offline Python CLI that audits WAF event logs in
newline-delimited JSON format. It highlights attack patterns that were not
blocked, blocked attacks, sensitive path probes, allowed sensitive path access,
known scanner user agents, and 5xx responses. Version **0.1.0**.

It reads local files only. It does not connect to a WAF, SIEM, or the network.

## Input format

Each non-empty line is one JSON object. Fields are read from the top level:

| Field | Type | Meaning |
| --- | --- | --- |
| `client_ip` | string | Client address (default: `unknown`) |
| `method` | string | HTTP method (upper-cased) |
| `uri` | string | Request URI (required, non-empty) |
| `action` | string | WAF action such as `allow`, `block`, or `deny` |
| `status` | integer | HTTP status code (default: `0`) |
| `rule_id` | string or integer | Matched rule identifier |
| `user_agent` | string | Client user agent |

Non-JSON lines, non-object JSON values, events without `uri`, and non-integer
`status` values are counted as malformed. Blank lines are ignored.

## Checks

- **high – `allowed_attack`:** SQL injection, XSS, or path traversal pattern in
  the decoded URI (query included, path included) and the event is not blocked.
- **medium – `blocked_attack`:** attack pattern with a blocking action
  (`block`, `blocked`, `deny`, `denied`, `drop`, `reject`) or status `403`,
  `406`, or `429`.
- **medium – `allowed_sensitive_path`:** sensitive path such as `/.env`,
  `/.git`, `/wp-admin`, `/phpmyadmin`, `/actuator/`, or `/config.json`, and the
  event is not blocked.
- **medium – `scanner_user_agent`:** user agent contains a known scanner token
  such as `sqlmap`, `nikto`, `nuclei`, `nmap`, or `gobuster`.
- **low – `sensitive_path_probe`:** sensitive path with a blocking action or
  blocking status.
- **low – `server_error_response`:** status is 500 or higher.

Findings are grouped per rule. Each finding has a count and up to three
examples with line numbers.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
waf-log-audit waf.jsonl
waf-log-audit waf.jsonl --json
waf-log-audit waf.jsonl --min-severity high
waf-log-audit waf.jsonl --fail-on-findings
python -m waf_log_audit waf.jsonl
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `waf.jsonl` had four events: an allowed SQL injection URI, a blocked XSS
URI, an allowed `/.env` request from `sqlmap/1.8`, a normal `/health` request,
and one malformed line.

Command:

```bash
waf-log-audit waf.jsonl
```

Real output:

```text
Scanned 1 file(s): 4 event(s), 3 allowed, 1 blocked, 1 malformed line(s).
Findings (4):
  [HIGH] allowed_attack (1): attack pattern was not blocked examples=line 1: GET /search?q=1%27%20union%20select%201-- (action=allow, kinds=sqli)
  [MEDIUM] allowed_sensitive_path (1): sensitive path was not blocked examples=line 3: GET /.env (action=allow)
  [MEDIUM] blocked_attack (1): attack pattern was blocked examples=line 2: GET /index.php?x=<script>alert(1)</script> (kind=xss, rule=941100)
  [MEDIUM] scanner_user_agent (1): known scanner user agent was seen examples=line 3: GET /.env (agent=sqlmap/1.8)
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `count`, `examples`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=waf_log_audit --cov-branch --cov-fail-under=85
```

These checks run on Python 3.10, 3.11, and 3.12. A `v*` tag runs the release
workflow, checks the tag against `pyproject.toml`, builds the wheel and source
distribution, and uploads both to a GitHub release.

## Honest limits

- Rules are regex heuristics over the URI only. They do not decode double
  encoding, parse request bodies, inspect headers other than `user_agent`, or
  evaluate WAF rule engine behavior.
- Patterns are small lists and can miss obfuscated payloads or flag benign
  strings such as an apostrophe or the word `select`.
- Numbers in the summary come from counts in the file. The tool does not know
  whether the WAF actually protected the origin or whether blocked traffic
  reached the server.
- Sensitive path matches are limited to the listed prefixes. Other paths,
  custom APIs, and application-specific endpoints are not modeled.
- The tool assumes one JSON object per line. Pretty-printed multi-line JSON,
  gzip files, syslog-prefixed lines, and compressed archives are not supported.
- There is no deduplication, rate calculation, time window, IP allowlist, or
  correlation across files. Each event is counted independently.
- Unreadable or malformed lines are reported, but the tool does not fail on
  malformed data unless no file could be read.
