"""Varda — cross-file correlation & per-IP attack story (P3).

Joins the independent P2 ``Finding`` objects into one structured attack story
per attacker, keyed on the shared ``actor`` space (source IP for http/ssh,
username for sudo). The join pulls in the ssh-side events the parser tagged as
correlation input (``ssh_auth_failure`` / ``ssh_auth_success`` /
``ssh_connection_closed``) as *context* — these are deliberately not findings
(P2 wrote no ssh rules); P3 is where they earn their place.

The deliverable is one ``Correlation`` per attacker: a time-ordered,
phase-labeled, cross-source timeline plus a ``confirmed_breach`` flag (an ssh
login success inside an *anchored* actor's timeline). Benign actors own no
finding, so they never anchor a story — the finding-anchor IS the false-positive
filter (``deploy``, ``192.168.1.100``'s publickey login, every browser IP and
the ``10.0.0.99`` rate-limit all vanish for free, with no allow-list).

Scope: correlation only. Prose narration, display grouping/sorting and the
"why NOT flagged" section are P4. All functions are pure and deterministic:
ordering comes from event timestamps (both formats emit tz-aware UTC, so a mixed
web+auth timeline sorts without a naive/aware ``TypeError``) — no clock, no
network, no randomness.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from detector import Finding
from parser import Event

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}
PHASE_ORDER = {"recon": 0, "attempt": 1, "success": 2, "lateral": 3}
SSH_CONTEXT_KINDS = ("ssh_auth_failure", "ssh_auth_success", "ssh_connection_closed")

# The one place correlation knows rule *names*: the web-attack recon/attempt
# split. brute_force_login is handled separately (it spans attempt->success in a
# single rule, so it splits on status, not name). Documented coupling; a per-rule
# `phase:` hint in rules.yaml is README future-work.
RULE_PHASE = {
    "repeated_forbidden_access": "recon",
    "recon_path_scan": "recon",
    "sqli_in_uri": "attempt",
    "path_traversal": "attempt",
}


@dataclass(frozen=True)
class Step:
    """One entry in an attack-story timeline: an event + its attack phase."""

    phase: str | None           # recon|attempt|success|lateral, or None for
    #                             unlabeled context (e.g. ssh session teardown)
    event: Event                # carries source_file/line_no/raw_line/kind/fields/ts
    rules: tuple[str, ...]      # rule names this event is evidence for; () for ssh context


@dataclass(frozen=True)
class Correlation:
    """One attacker's joined story. P4 renders this; P3 only builds it."""

    actor: str                          # IP or username — the join key
    severity: str                       # max severity across this actor's findings
    cross_source: bool                  # timeline spans > 1 source_file
    confirmed_breach: bool              # an ssh_auth_success sits in this timeline
    sources: tuple[str, ...]            # sorted distinct source files involved
    findings: tuple[Finding, ...]       # this actor's findings, time-sorted
    timeline: tuple[Step, ...]          # merged evidence + ssh context, deduped, time-sorted
    start: datetime                     # first timeline timestamp
    end: datetime                       # last timeline timestamp


def phase_of(event: Event, rules: tuple[str, ...]) -> str | None:
    """Map an event (+ the rules it's evidence for) to an attack-story phase.

    Deterministic, keyed on event kind + fields first; rule membership only for
    the web-attack recon/attempt split. Returns ``None`` for unlabeled context
    (ssh session teardown) so the step stays visible without claiming a phase —
    tagging a ``[preauth]`` close as ``lateral`` would inflate D1's story.
    """
    kind = event.kind
    if kind == "ssh_auth_success":
        return "success"                                    # login landed
    if kind == "ssh_auth_failure":
        # invalid user -> enumeration (D2 test/root/ubuntu); valid -> guessing
        # a real account (D1 admin).
        return "recon" if event.fields.get("invalid_user") else "attempt"
    if kind == "sudo_command":
        return "lateral"                                    # post-access privileged action (D5)
    if kind == "ssh_connection_closed":
        return None                                         # session teardown — context, no phase
    if kind == "http_request":
        if "brute_force_login" in rules:
            return "success" if event.fields.get("status") == 200 else "attempt"
        # Defensive: if an event were ever evidence for >1 phase-carrying rule
        # (never happens in the sample data — the rules are orthogonal), the
        # highest-PHASE_ORDER phase wins so an active exploit beats recon.
        phases = [RULE_PHASE[r] for r in rules if r in RULE_PHASE]
        if phases:
            return max(phases, key=lambda p: PHASE_ORDER[p])
        return "attempt"                                    # conservative default for evidence http
    return None                                             # unknown kind — unlabeled context


def correlate(findings: list[Finding], events: list[Event]) -> list[Correlation]:
    """Build one attack story per attacker, anchored on findings.

    1. Group findings by actor — benign actors own no finding, so they never
       anchor a story (the finding-anchor is the false-positive filter).
    2. Index ssh context events (the raw ssh side the parser tagged as input)
       by actor — this is where ssh events enter, via the ``events`` argument.
    3. Build an ``(source_file, line_no) -> {rule names}`` index over findings.
    4. Per anchored actor: merge finding evidence + ssh context into one
       deduped, time-sorted, phase-labeled timeline; derive the flags.

    Returns correlations sorted ``(-severity, start, actor)`` — deterministic;
    the final display sort is P4's call. ``correlate([], events) == []``.
    """
    # 1. anchor on findings
    findings_by_actor: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_actor.setdefault(f.actor, []).append(f)

    # 2. ssh context, indexed by actor (filtered from the full event stream)
    ctx: dict[str, list[Event]] = {}
    for e in events:
        if e.kind in SSH_CONTEXT_KINDS:
            ctx.setdefault(e.actor, []).append(e)

    # 3. evidence event -> the rule name(s) it supports
    rules_by_event: dict[tuple[str, int], set[str]] = {}
    for f in findings:
        for e in f.events:
            rules_by_event.setdefault((e.source_file, e.line_no), set()).add(f.rule)

    correlations: list[Correlation] = []
    for actor, actor_findings in findings_by_actor.items():
        # evidence: union of finding events, deduped by (source_file, line_no)
        merged: dict[tuple[str, int], Event] = {}
        for f in actor_findings:
            for e in f.events:
                merged.setdefault((e.source_file, e.line_no), e)
        # context: this actor's ssh events, deduped against evidence (defensive —
        # P2 has no ssh rules, so there is no overlap today)
        for e in ctx.get(actor, []):
            merged.setdefault((e.source_file, e.line_no), e)

        ordered = sorted(
            merged.values(),
            key=lambda e: (e.timestamp, e.source_file, e.line_no),
        )
        timeline = tuple(
            _step(e, rules_by_event.get((e.source_file, e.line_no), set()))
            for e in ordered
        )

        sources = tuple(sorted({e.source_file for e in ordered}))
        severity = max(
            (f.severity for f in actor_findings), key=lambda s: SEVERITY_ORDER[s]
        )
        correlations.append(Correlation(
            actor=actor,
            severity=severity,
            cross_source=len(sources) > 1,
            confirmed_breach=any(s.event.kind == "ssh_auth_success" for s in timeline),
            sources=sources,
            findings=tuple(sorted(actor_findings, key=lambda f: (f.timestamp, f.rule))),
            timeline=timeline,
            start=ordered[0].timestamp,
            end=ordered[-1].timestamp,
        ))

    correlations.sort(key=lambda c: (-SEVERITY_ORDER[c.severity], c.start, c.actor))
    return correlations


def _step(event: Event, rule_names: set[str]) -> Step:
    """Wrap an event as a phase-labeled timeline Step (rules sorted for determinism)."""
    rules = tuple(sorted(rule_names))
    return Step(phase=phase_of(event, rules), event=event, rules=rules)
