"""Varda — log line parsers (P1).

Turns raw Apache-access and syslog auth lines into a single normalized ``Event``
shape, with provenance, so that P2 (detection) and P3 (correlation) consume one
schema instead of reconciling two. **Parsing only — this module detects nothing.**

Explicit assumptions (stated, not hidden):

* The syslog lines carry no year and no timezone; the Apache lines are ``+0000``.
  We assume **year 2025** (``ASSUMED_YEAR``) and **UTC** throughout, so both
  formats emit tz-aware UTC datetimes that P3 can compare directly.
* Month abbreviations are English (Jan..Dec). We resolve them via an explicit
  ``_MONTHS`` map rather than ``strptime("%b")``, which is locale-dependent and
  raises ``ValueError`` under a non-English ``LC_TIME`` (e.g. pl_PL: ``Jul`` ->
  ``lip``). The map keeps the parser deterministic regardless of host locale.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

# --- Assumptions (see module docstring) ------------------------------------
ASSUMED_YEAR = 2025  # syslog lines carry no year
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass(frozen=True)
class Event:
    """One normalized log event. Single shape for both formats."""

    source_file: str        # provenance: "webserver.log" / "auth.log"
    line_no: int            # provenance: 1-based line number
    raw_line: str           # provenance: kept verbatim as evidence for the P4 report
    timestamp: datetime     # tz-aware, UTC
    kind: str               # http_request | ssh_auth_failure | ssh_auth_success
    #                         | sudo_command | ssh_connection_closed
    actor: str              # source IP when present, else username — correlation key
    fields: dict            # format-specific parsed payload (P2 consumes this)


@dataclass
class ParseStats:
    """Mutable tally owned by the caller; the lazy generator mutates it."""

    parsed: int = 0
    skipped: int = 0


# --- Format regexes --------------------------------------------------------
# Apache common log format. Anchored on `[...]` and `"..."` because both the
# timestamp and the request contain internal spaces that line.split() would
# mis-tokenize. `"(?P<request>[^"]*)"` captures the WHOLE request verbatim
# (spaces, semicolons, apostrophes included).
APACHE = re.compile(
    r'^(?P<ip>\S+) (?P<ident>\S+) (?P<authuser>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)\s*$'
)

# Syslog envelope: `Mon DD HH:MM:SS host proc[pid]: message`. The message is
# then dispatched on `proc` to a per-shape sub-regex below.
SYSLOG = re.compile(
    r'^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) '
    r'(?P<proc>\w+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$'
)

# `(?:(?P<invalid>invalid user) )?` captures the user-enumeration prefix.
_SSH_FAIL = re.compile(
    r'^Failed password for (?:(?P<invalid>invalid user) )?(?P<user>\S+) '
    r'from (?P<ip>\S+) port (?P<port>\d+) ssh2$'
)
# `password|publickey` kept distinct — needed to tell F2 (publickey admin) apart.
_SSH_OK = re.compile(
    r'^Accepted (?P<method>password|publickey) for (?P<user>\S+) '
    r'from (?P<ip>\S+) port (?P<port>\d+) ssh2$'
)
_SSH_CLOSE = re.compile(
    r'^Connection closed by (?P<ip>\S+) port (?P<port>\d+)(?: \[preauth\])?$'
)
_SUDO = re.compile(
    r'^(?P<user>\S+) : TTY=(?P<tty>\S+) ; PWD=(?P<pwd>\S+) ; '
    r'USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)$'
)


# --- Timestamp helpers (locale-independent, tz-aware UTC) ------------------
def _apache_ts(ts: str) -> Optional[datetime]:
    """`03/Jul/2025:10:00:01 +0000` -> tz-aware UTC datetime, or None if malformed."""
    try:
        date_part, tz_part = ts.split(" ")
        dmy, clock = date_part.split(":", 1)
        day, mon, year = dmy.split("/")
        hh, mm, ss = clock.split(":")
        month = _MONTHS.get(mon)
        if month is None:
            return None
        sign = -1 if tz_part[0] == "-" else 1
        offset = timezone(sign * timedelta(hours=int(tz_part[1:3]), minutes=int(tz_part[3:5])))
        return datetime(
            int(year), month, int(day), int(hh), int(mm), int(ss), tzinfo=offset
        ).astimezone(timezone.utc)
    except (ValueError, IndexError):
        return None


def _syslog_ts(ts: str) -> Optional[datetime]:
    """`Jul  3 10:00:03` -> tz-aware UTC datetime (assumed year + UTC), or None."""
    try:
        mon, day, clock = ts.split()
        hh, mm, ss = clock.split(":")
        month = _MONTHS.get(mon)
        if month is None:
            return None
        return datetime(ASSUMED_YEAR, month, int(day), int(hh), int(mm), int(ss),
                        tzinfo=timezone.utc)
    except ValueError:
        return None


# --- Per-format parsers ----------------------------------------------------
def parse_apache_line(raw: str, line_no: int, source_file: str) -> Optional[Event]:
    """Parse one Apache access line, or return None if it is not one."""
    m = APACHE.match(raw)
    if not m:
        return None
    ts = _apache_ts(m["ts"])
    if ts is None:
        return None
    # Split ONLY the request: first token = method, last = protocol, middle =
    # the full URI (joined back, so spaces inside the URI survive — D3/F1).
    parts = m["request"].split(" ")
    fields = {
        "ip": m["ip"],
        "method": parts[0],
        "uri": " ".join(parts[1:-1]),
        "protocol": parts[-1],
        "status": int(m["status"]),
        "size": int(m["size"]) if m["size"].isdigit() else None,
    }
    return Event(source_file, line_no, raw, ts, "http_request", m["ip"], fields)


def parse_syslog_line(raw: str, line_no: int, source_file: str) -> Optional[Event]:
    """Parse one syslog auth line, or return None if it is not one (or unmodeled)."""
    m = SYSLOG.match(raw)
    if not m:
        return None
    ts = _syslog_ts(m["ts"])
    if ts is None:
        return None
    proc = m["proc"]
    msg = m["msg"].strip()  # sudo right-pads the username; strip then sub-match

    if proc == "sshd":
        fm = _SSH_FAIL.match(msg)
        if fm:
            fields = {
                "user": fm["user"],
                "ip": fm["ip"],
                "port": int(fm["port"]),
                "method": "password",
                "invalid_user": bool(fm["invalid"]),
            }
            return Event(source_file, line_no, raw, ts, "ssh_auth_failure", fm["ip"], fields)
        om = _SSH_OK.match(msg)
        if om:
            fields = {
                "user": om["user"],
                "ip": om["ip"],
                "port": int(om["port"]),
                "method": om["method"],
            }
            return Event(source_file, line_no, raw, ts, "ssh_auth_success", om["ip"], fields)
        cm = _SSH_CLOSE.match(msg)
        if cm:
            fields = {"ip": cm["ip"], "port": int(cm["port"])}
            return Event(source_file, line_no, raw, ts, "ssh_connection_closed", cm["ip"], fields)
        return None  # unmodeled sshd message

    if proc == "sudo":
        sm = _SUDO.match(msg)
        if sm:
            # sudo lines carry no IP: the actor IS the user (the "OR username" branch).
            fields = {
                "user": sm["user"],
                "target_user": sm["target"],
                "command": sm["command"],
                "tty": sm["tty"],
                "pwd": sm["pwd"],
            }
            return Event(source_file, line_no, raw, ts, "sudo_command", sm["user"], fields)
        return None  # unmodeled sudo message

    return None  # other proc — not a parse target in P1


# --- Dispatch + lazy file reader -------------------------------------------
def parse_line(raw: str, line_no: int, source_file: str) -> Optional[Event]:
    """Try each format; first match wins. Neither -> None (malformed/unparseable).

    The two format regexes are structurally disjoint (Apache starts with an IP,
    syslog with `Mon DD HH:MM:SS`), so order does not cause cross-matching; this
    keeps parsing decoupled from the CLI argument order / filenames.
    """
    if not raw.strip():
        return None
    return (
        parse_apache_line(raw, line_no, source_file)
        or parse_syslog_line(raw, line_no, source_file)
    )


def iter_events(path: Path, stats: ParseStats) -> Iterator[Event]:
    """Lazily yield Events from a log file, mutating `stats` as it goes.

    Reads one line at a time (never slurps the file). Malformed lines are
    counted in `stats.skipped` and skipped — never raised (F3). Blank lines are
    ignored and NOT counted (skipped means "malformed", the number worth
    surfacing). Counts are correct once the generator is fully consumed.

    Decoding is tolerant (``errors="replace"``): a stray non-UTF-8 byte yields a
    replacement char rather than aborting the run — consistent with "malformed
    lines counted, never fatal". On the ASCII sample logs this is a no-op.
    """
    with path.open(encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, 1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue  # blank line: ignored, not counted as skipped
            event = parse_line(line, line_no, path.name)
            if event is None:
                stats.skipped += 1  # F3: malformed/unparseable — count, do not crash
                continue
            stats.parsed += 1
            yield event