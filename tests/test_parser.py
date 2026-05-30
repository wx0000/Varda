"""P1 parser tests — table-driven, asserted against VERBATIM sample-log lines.

Coverage map (Golden Dataset, parse-level only — detection is P2):
  * Apache positives A1-A7: D1, D3, D2 fields present + F1 apostrophe / F4 429
    parse cleanly (the parser EXPOSES the fields; non-trigger is decided in P2).
  * Syslog positives B1-B7: D1, D2 enum, D5, F2 publickey-distinct.
  * F3 malformed: the real L26 garbage line is skipped + counted, never raised.

Tests are deterministic: no network, no randomness, no wall-clock. Sample logs
are located relative to the repo root so the suite is cwd-independent.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from parser import (
    Event,
    ParseStats,
    iter_events,
    parse_apache_line,
    parse_line,
    parse_syslog_line,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE = REPO_ROOT / "sample-logs"
UTC = timezone.utc


# --- A. Apache positives (verbatim webserver.log lines) --------------------
APACHE_CASES = [
    ("A1",
     '192.168.1.10 - - [03/Jul/2025:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 1234',
     dict(kind="http_request", actor="192.168.1.10", ts=datetime(2025, 7, 3, 10, 0, 1, tzinfo=UTC),
          method="GET", uri="/index.html", protocol="HTTP/1.1", status=200, size=1234)),
    ("A2",  # D1 — brute-force POST /login 401
     '10.0.0.50 - - [03/Jul/2025:10:00:03 +0000] "POST /login HTTP/1.1" 401 54',
     dict(kind="http_request", actor="10.0.0.50", ts=datetime(2025, 7, 3, 10, 0, 3, tzinfo=UTC),
          method="POST", uri="/login", protocol="HTTP/1.1", status=401)),
    ("A3",  # D3 — SQLi payload 1; the spaces-inside-request proof
     '10.0.0.88 - - [03/Jul/2025:10:00:14 +0000] "GET /search?q=\' UNION SELECT * FROM users-- HTTP/1.1" 200 54',
     dict(kind="http_request", actor="10.0.0.88", ts=datetime(2025, 7, 3, 10, 0, 14, tzinfo=UTC),
          method="GET", uri="/search?q=' UNION SELECT * FROM users--", protocol="HTTP/1.1", status=200)),
    ("A4",  # F1 — apostrophe in a surname must parse cleanly (no error)
     '192.168.1.14 - - [03/Jul/2025:10:00:15 +0000] "GET /search?q=O\'Brien HTTP/1.1" 200 2341',
     dict(kind="http_request", actor="192.168.1.14", ts=datetime(2025, 7, 3, 10, 0, 15, tzinfo=UTC),
          method="GET", uri="/search?q=O'Brien", protocol="HTTP/1.1", status=200, size=2341)),
    ("A5",  # D3 — SQLi payload 2
     '10.0.0.88 - - [03/Jul/2025:10:00:16 +0000] "GET /search?q=1; DROP TABLE users-- HTTP/1.1" 200 54',
     dict(kind="http_request", actor="10.0.0.88", ts=datetime(2025, 7, 3, 10, 0, 16, tzinfo=UTC),
          method="GET", uri="/search?q=1; DROP TABLE users--", protocol="HTTP/1.1", status=200)),
    ("A6",  # D2 — path traversal
     '203.0.113.5 - - [03/Jul/2025:10:00:12 +0000] "GET /admin/../../../etc/passwd HTTP/1.1" 400 0',
     dict(kind="http_request", actor="203.0.113.5", ts=datetime(2025, 7, 3, 10, 0, 12, tzinfo=UTC),
          method="GET", uri="/admin/../../../etc/passwd", protocol="HTTP/1.1", status=400, size=0)),
    ("A7",  # F4 — 429 parsed as int (distinguishing it from 401 is P2)
     '10.0.0.99 - - [03/Jul/2025:10:00:24 +0000] "POST /api/users HTTP/1.1" 429 32',
     dict(kind="http_request", actor="10.0.0.99", ts=datetime(2025, 7, 3, 10, 0, 24, tzinfo=UTC),
          method="POST", uri="/api/users", protocol="HTTP/1.1", status=429, size=32)),
]


@pytest.mark.parametrize("case_id, raw, exp", APACHE_CASES, ids=[c[0] for c in APACHE_CASES])
def test_apache_positives(case_id, raw, exp):
    ev = parse_line(raw, 1, "webserver.log")
    assert ev is not None, f"{case_id}: expected an Event, got None"
    assert ev.kind == exp["kind"]
    assert ev.actor == exp["actor"]
    assert ev.timestamp == exp["ts"]
    for key in ("method", "uri", "protocol", "status", "size"):
        if key in exp:
            assert ev.fields[key] == exp[key], f"{case_id}: fields[{key!r}]"


# --- B. Syslog positives (verbatim auth.log lines) -------------------------
SYSLOG_CASES = [
    ("B1",  # D1 — failed password; proves year+UTC injection + space-padded day
     'Jul  3 10:00:03 server sshd[1234]: Failed password for admin from 10.0.0.50 port 52341 ssh2',
     dict(kind="ssh_auth_failure", actor="10.0.0.50", ts=datetime(2025, 7, 3, 10, 0, 3, tzinfo=UTC),
          user="admin", method="password", invalid_user=False)),
    ("B2",  # D1 — the successful breach
     'Jul  3 10:00:07 server sshd[1234]: Accepted password for admin from 10.0.0.50 port 52345 ssh2',
     dict(kind="ssh_auth_success", actor="10.0.0.50", ts=datetime(2025, 7, 3, 10, 0, 7, tzinfo=UTC),
          user="admin", method="password")),
    ("B3",  # D2 — ssh user enumeration
     'Jul  3 10:00:09 server sshd[1235]: Failed password for invalid user test from 203.0.113.5 port 44123 ssh2',
     dict(kind="ssh_auth_failure", actor="203.0.113.5", ts=datetime(2025, 7, 3, 10, 0, 9, tzinfo=UTC),
          user="test", invalid_user=True)),
    ("B4",  # D5 — sensitive-file access; actor is the USERNAME (no IP)
     'Jul  3 10:00:15 server sudo: johndoe : TTY=pts/0 ; PWD=/home/johndoe ; USER=root ; COMMAND=/bin/cat /etc/shadow',
     dict(kind="sudo_command", actor="johndoe", ts=datetime(2025, 7, 3, 10, 0, 15, tzinfo=UTC),
          user="johndoe", target_user="root", command="/bin/cat /etc/shadow")),
    ("B5",  # F2 — publickey kept DISTINCT from password
     'Jul  3 10:00:18 server sshd[1240]: Accepted publickey for deploy from 192.168.1.100 port 39281 ssh2',
     dict(kind="ssh_auth_success", actor="192.168.1.100", ts=datetime(2025, 7, 3, 10, 0, 18, tzinfo=UTC),
          user="deploy", method="publickey")),
    ("B6",  # F2 — legit admin sudo
     'Jul  3 10:00:20 server sudo: deploy : TTY=pts/1 ; PWD=/var/www ; USER=root ; COMMAND=/bin/systemctl restart nginx',
     dict(kind="sudo_command", actor="deploy", ts=datetime(2025, 7, 3, 10, 0, 20, tzinfo=UTC),
          user="deploy", target_user="root", command="/bin/systemctl restart nginx")),
    ("B7",  # connection closed (optional [preauth] suffix)
     'Jul  3 10:00:25 server sshd[1245]: Connection closed by 10.0.0.50 port 52345 [preauth]',
     dict(kind="ssh_connection_closed", actor="10.0.0.50", ts=datetime(2025, 7, 3, 10, 0, 25, tzinfo=UTC))),
]


@pytest.mark.parametrize("case_id, raw, exp", SYSLOG_CASES, ids=[c[0] for c in SYSLOG_CASES])
def test_syslog_positives(case_id, raw, exp):
    ev = parse_line(raw, 1, "auth.log")
    assert ev is not None, f"{case_id}: expected an Event, got None"
    assert ev.kind == exp["kind"]
    assert ev.actor == exp["actor"]
    assert ev.timestamp == exp["ts"]
    for key in ("user", "method", "invalid_user", "target_user", "command"):
        if key in exp:
            assert ev.fields[key] == exp[key], f"{case_id}: fields[{key!r}]"


# --- Dispatch disjointness (proves the format-agnostic dispatch rationale) -
def test_dispatch_is_disjoint():
    apache = '192.168.1.10 - - [03/Jul/2025:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 1234'
    syslog = 'Jul  3 10:00:03 server sshd[1234]: Failed password for admin from 10.0.0.50 port 52341 ssh2'
    assert parse_apache_line(apache, 1, "webserver.log") is not None
    assert parse_syslog_line(apache, 1, "webserver.log") is None
    assert parse_syslog_line(syslog, 1, "auth.log") is not None
    assert parse_apache_line(syslog, 1, "auth.log") is None


# --- C. F3 / malformed — the "does not crash" guarantee --------------------
@pytest.mark.parametrize("raw", [
    "[MALFORMED ENTRY - system restart",  # C1 — the real webserver.log L26
    "",                                    # C2 — empty
    "   ",                                 # C2 — whitespace only
    "totally not a log line",              # C3 — random text
])
def test_malformed_returns_none(raw):
    assert parse_line(raw, 26, "webserver.log") is None


# --- D. Integration over the real files (lazy + count + no crash) ----------
def test_iter_events_webserver():
    stats = ParseStats()
    events = list(iter_events(SAMPLE / "webserver.log", stats))
    assert len(events) == 32           # 33 lines - 1 malformed (L26)
    assert stats.parsed == 32
    assert stats.skipped == 1          # F3 in situ — counted, not crashed
    assert all(e.kind == "http_request" for e in events)
    assert all(e.source_file == "webserver.log" for e in events)


def test_iter_events_auth():
    stats = ParseStats()
    events = list(iter_events(SAMPLE / "auth.log", stats))
    assert len(events) == 12
    assert stats.parsed == 12
    assert stats.skipped == 0
    assert {e.kind for e in events} == {
        "ssh_auth_failure", "ssh_auth_success", "sudo_command", "ssh_connection_closed",
    }
    assert all(e.source_file == "auth.log" for e in events)


def test_iter_events_is_lazy():
    # Pulling one event must not have consumed the whole file: if iter_events
    # slurped, stats.parsed would already be 32 here, not 1.
    stats = ParseStats()
    gen = iter_events(SAMPLE / "webserver.log", stats)
    first = next(gen)
    assert isinstance(first, Event)
    assert first.line_no == 1
    assert stats.parsed == 1
    gen.close()
