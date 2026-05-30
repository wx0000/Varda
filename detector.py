"""Varda — detection engine (P2).

Turns the normalized ``Event`` stream from ``parser.py`` into security
``Finding`` objects, driven entirely by rules loaded from ``rules.yaml``.
**Nothing about *what* to detect lives here** — thresholds, patterns and
severities live in the config; this module only knows *how* to evaluate three
rule shapes:

* ``regex``     — a single line is dispositive (SQLi, traversal, sensitive file).
* ``threshold`` — volume in a time window (403 probing, recon path scan).
* ``sequence``  — ordered state: N failures *then* a success (brute force).

Out of scope for P2: P3 correlation (joining web + auth findings by IP) and the
P4 report. The ssh-side ``ssh_auth_failure`` / ``ssh_auth_success`` events are
P3's raw material — there are deliberately **no ssh detection rules** here.

All functions are pure and deterministic: no clock, no network, no randomness.
Time windows are computed from parsed event timestamps only, so tests are
reproducible. ``detect(events, [])`` returns ``[]`` — proof the engine is purely
config-driven and hardcodes no detection.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator

import yaml

from parser import Event

_VALID_TYPES = {"regex", "threshold", "sequence"}


@dataclass(frozen=True)
class Finding:
    """One security finding. P3 (correlation) and P4 (report) consume this."""

    rule: str                     # rule name, e.g. "sqli_in_uri"
    severity: str                 # low | medium | high — straight from the rule
    actor: str                    # IP or username — the P3 correlation key
    description: str              # human-readable, from the rule
    timestamp: datetime           # earliest evidence event — for P4 severity/time sort
    events: tuple[Event, ...]     # evidence: carries raw_line / line_no for the report


# --- config ----------------------------------------------------------------
def load_rules(path: Path) -> list[dict]:
    """Load + validate rules from YAML. Fail loud on a bad config.

    Each rule must carry ``name``, ``type``, ``severity``; ``type`` must be one
    of regex/threshold/sequence. Regex patterns are compiled once here (stored
    under the private ``_regex`` key) so the hot path never recompiles.
    """
    data = yaml.safe_load(Path(path).read_text()) or {}
    rules = data.get("rules") or []
    for r in rules:
        for required in ("name", "type", "severity"):
            if required not in r:
                raise ValueError(f"rule {r!r} missing required key {required!r}")
        if r["type"] not in _VALID_TYPES:
            raise ValueError(
                f"rule {r['name']!r} has unknown type {r['type']!r} "
                f"(expected one of {sorted(_VALID_TYPES)})"
            )
        if r["type"] == "regex":
            r["_regex"] = re.compile(r["pattern"])
    return rules


# --- selection -------------------------------------------------------------
def select(events: list[Event], selector: dict) -> Iterator[Event]:
    """Filter events by ``kind`` and the optional ``where`` predicates.

    The shared selector primitive: detection rules use it to pick candidate
    events, and the P4 reporter reuses it to ground "why NOT flagged" dismissals
    (selection only — it yields events, never a ``Finding`` or an alarm).

    Supported predicates (kept small + table-driven so new rules need no engine
    edit): ``status_in: [...]`` (membership) and field equality on any field
    (``status: N``, ``uri: /login``, ``method: POST``). ``kind`` is optional — a
    kind-less selector matches across kinds (e.g. ``where: {user: deploy}`` spans
    an ssh login and a sudo command for the same user).
    """
    kind = selector.get("kind")
    where = selector.get("where", {}) or {}
    for e in events:
        if kind is not None and e.kind != kind:
            continue
        ok = True
        for key, val in where.items():
            if key == "status_in":
                if e.fields.get("status") not in val:
                    ok = False
                    break
            elif e.fields.get(key) != val:
                ok = False
                break
        if ok:
            yield e


def _by_actor(events: Iterator[Event]) -> dict[str, list[Event]]:
    """Group selected events by actor, each list sorted chronologically."""
    groups: dict[str, list[Event]] = {}
    for e in events:
        groups.setdefault(e.actor, []).append(e)
    for evs in groups.values():
        evs.sort(key=lambda e: e.timestamp)
    return groups


# --- rule evaluators -------------------------------------------------------
def apply_regex(events: list[Event], rule: dict) -> list[Finding]:
    """One finding per selected event whose ``field`` matches the pattern."""
    field = rule["field"]
    pattern = rule["_regex"]
    findings = []
    for e in select(events, rule.get("selector", {})):
        value = e.fields.get(field)
        if value is not None and pattern.search(str(value)):
            findings.append(Finding(
                rule=rule["name"], severity=rule["severity"], actor=e.actor,
                description=rule["description"], timestamp=e.timestamp, events=(e,),
            ))
    findings.sort(key=lambda f: (f.timestamp, f.actor))
    return findings


def apply_threshold(events: list[Event], rule: dict) -> list[Finding]:
    """Fire once per actor when ``count`` events (or distinct values) fall within
    ``window_seconds``. Sliding window over the actor's sorted events; the first
    qualifying window is the evidence."""
    spec = rule["threshold"]
    count = spec["count"]
    window = spec["window_seconds"]
    distinct = rule.get("distinct")
    findings = []
    for actor, evs in _by_actor(select(events, rule.get("selector", {}))).items():
        for i, start in enumerate(evs):
            in_window = [
                e for e in evs[i:]
                if (e.timestamp - start.timestamp).total_seconds() <= window
            ]
            if distinct:
                measure = len({e.fields.get(distinct) for e in in_window})
            else:
                measure = len(in_window)
            if measure >= count:
                findings.append(Finding(
                    rule=rule["name"], severity=rule["severity"], actor=actor,
                    description=rule["description"],
                    timestamp=in_window[0].timestamp, events=tuple(in_window),
                ))
                break  # one finding per actor
    findings.sort(key=lambda f: (f.timestamp, f.actor))
    return findings


def apply_sequence(events: list[Event], rule: dict) -> list[Finding]:
    """Fire when, per actor, >= ``min_failures`` ``failure_status`` events precede
    a ``success_status`` event within ``window_seconds`` — N failures then success."""
    spec = rule["sequence"]
    fail_status = spec["failure_status"]
    ok_status = spec["success_status"]
    min_failures = spec["min_failures"]
    window = spec["window_seconds"]
    findings = []
    for actor, evs in _by_actor(select(events, rule.get("selector", {}))).items():
        for success in (e for e in evs if e.fields.get("status") == ok_status):
            fails = [
                e for e in evs
                if e.fields.get("status") == fail_status
                and 0 <= (success.timestamp - e.timestamp).total_seconds() <= window
            ]
            if len(fails) >= min_failures:
                evidence = tuple(fails + [success])
                findings.append(Finding(
                    rule=rule["name"], severity=rule["severity"], actor=actor,
                    description=rule["description"],
                    timestamp=evidence[0].timestamp, events=evidence,
                ))
                break  # one finding per actor
    findings.sort(key=lambda f: (f.timestamp, f.actor))
    return findings


# --- dispatch --------------------------------------------------------------
_EVALUATORS = {
    "regex": apply_regex,
    "threshold": apply_threshold,
    "sequence": apply_sequence,
}


def detect(events: list[Event], rules: list[dict]) -> list[Finding]:
    """Apply every rule to the event stream. Deterministic order: rule order,
    then (timestamp, actor) within each rule. No rules -> no findings."""
    findings: list[Finding] = []
    for rule in rules:
        findings.extend(_EVALUATORS[rule["type"]](events, rule))
    return findings
