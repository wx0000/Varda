"""Varda — actionable report renderer (P4).

Pure presentation: turns the P3 ``Correlation`` objects into a grouped,
severity-sorted, human-readable report (what / where / when / why / severity per
incident, plus a per-IP attack story), and renders a visible **"why NOT flagged"**
section for the benign traps.

**No new detection, no new correlation here.** Everything an incident says is read
straight off the existing ``Correlation`` / ``Finding`` / ``Step`` structures —
severity, the ``cross_source`` / ``confirmed_breach`` verdict, and the
phase-labeled timeline are taken verbatim, never recomputed.

The "why NOT flagged" cases own no ``Finding`` (the detector deliberately emits
nothing for them), so their text comes from a config-driven, **evidence-grounded**
``dismissals:`` block in the same YAML as the rules:

* one ``selector`` per entry, evaluated with the shared ``detector.select``
  primitive (selection, not detection — it yields events, never a ``Finding`` and
  never an alarm);
* a dismissal renders **only if a real log line matches** and is **skipped
  silently otherwise**, so the report never claims a dismissal for an actor absent
  from the logs;
* a consistency guard drops any dismissal whose evidence actor also produced a
  finding, so an actor can never be both flagged and dismissed.

All functions are pure and deterministic — no clock, no network, no randomness.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import yaml

from correlator import Correlation, SEVERITY_ORDER, Step
from detector import select
from parser import Event

# Stable sentinel between the incidents region and the dismissals region. The
# end-to-end test imports THIS constant to split the report, so the split point
# can never silently desync from the rendered header.
REVIEWED_HEADER = "--- NOT FLAGGED (reviewed) ---"

_REQUIRED_DISMISSAL_KEYS = ("label", "looks_like", "selector", "reason")


@dataclass(frozen=True)
class ResolvedDismissal:
    """A config dismissal that matched real log lines. P4 renders this."""

    label: str                      # the actor/handle, e.g. "deploy" / "192.168.1.14"
    looks_like: str                 # the surface pattern it superficially resembles
    reason: str                     # why it is benign (human judgment, from config)
    events: tuple[Event, ...]       # the real, matched evidence lines (grounding)


# --- config ----------------------------------------------------------------
def load_dismissals(path: Path) -> list[dict]:
    """Load + validate the ``dismissals:`` block from the rules YAML.

    Fail loud on a malformed entry (mirrors ``detector.load_rules``): each entry
    must carry ``label``, ``looks_like``, ``selector``, ``reason``. A *malformed*
    dismissal raises; a *well-formed* selector that matches nothing is the
    reporter's silent-skip case, not an error.
    """
    data = yaml.safe_load(Path(path).read_text()) or {}
    dismissals = data.get("dismissals") or []
    for d in dismissals:
        for required in _REQUIRED_DISMISSAL_KEYS:
            if required not in d:
                raise ValueError(
                    f"dismissal {d!r} missing required key {required!r}"
                )
    return dismissals


def resolve_dismissals(
    events: list[Event], dismissals_cfg: list[dict], finding_actors: set[str]
) -> list[ResolvedDismissal]:
    """Ground each config dismissal against the real events.

    * Run the single ``selector`` through ``detector.select`` (selection only).
    * **Skip silently** if nothing matches — no fabricated dismissals.
    * **Skip** (consistency guard) if ANY matched event's actor also produced a
      finding — an actor cannot be both flagged and dismissed.
    """
    resolved: list[ResolvedDismissal] = []
    for d in dismissals_cfg:
        matched = sorted(
            select(events, d["selector"]),
            key=lambda e: (e.timestamp, e.source_file, e.line_no),
        )
        if not matched:
            continue  # grounding: no real line → no dismissal
        if {e.actor for e in matched} & finding_actors:
            continue  # guard: every evidence actor must be unflagged
        resolved.append(ResolvedDismissal(
            label=d["label"], looks_like=d["looks_like"],
            reason=d["reason"], events=tuple(matched),
        ))
    return resolved


# --- rendering helpers -----------------------------------------------------
def _event_summary(e: Event) -> str:
    """One-line human summary of an event, from its parsed fields."""
    f = e.fields
    if e.kind == "http_request":
        return f"{f.get('method')} {f.get('uri')} → {f.get('status')}"
    if e.kind == "ssh_auth_failure":
        who = f"invalid user {f.get('user')}" if f.get("invalid_user") else f.get("user")
        return f"Failed password for {who}"
    if e.kind == "ssh_auth_success":
        return f"Accepted {f.get('method')} for {f.get('user')}"
    if e.kind == "ssh_connection_closed":
        return "Connection closed"
    if e.kind == "sudo_command":
        return f"sudo COMMAND={f.get('command')}"
    return e.raw_line


def _phase_chain(timeline: tuple[Step, ...]) -> str:
    """Compact ordered phase chain: labeled steps only (unlabeled context
    skipped), consecutive repeats collapsed (attempt×8 → success×2)."""
    labeled = [s.phase for s in timeline if s.phase is not None]
    if not labeled:
        return "(context only)"
    runs: list[list] = []
    for phase in labeled:
        if runs and runs[-1][0] == phase:
            runs[-1][1] += 1
        else:
            runs.append([phase, 1])
    return " → ".join(p if n == 1 else f"{p}×{n}" for p, n in runs)


def _verdict(c: Correlation) -> str:
    """Header verdict — a pure function of the two existing flags (no new judgment)."""
    if c.confirmed_breach:
        head = "CONFIRMED BREACH"
    elif c.cross_source:
        head = "attempted, no breach"
    else:
        return "single-source"
    return f"{head} (cross-source: {' + '.join(c.sources)})"


def _what_items(c: Correlation) -> list[str]:
    """The 'what' — distinct ``rule — description`` items, in finding order.
    One per line in the report (no semicolon join), so multi-finding incidents
    stay readable."""
    seen: list[tuple[str, str]] = []
    for f in c.findings:
        if all(name != f.rule for name, _ in seen):
            seen.append((f.rule, f.description))
    return [f"{name} — {desc}" for name, desc in seen]


def _why(c: Correlation) -> str:
    """The 'why' — the config descriptions plus a mechanical flag-derived clause."""
    descs: list[str] = []
    for f in c.findings:
        if f.description not in descs:
            descs.append(f.description)
    why = " ".join(descs)
    if c.confirmed_breach:
        why += " Corroborated across sources with a successful login — breach confirmed."
    elif c.cross_source:
        why += " Corroborated across sources as reconnaissance; no successful login — attempted, not breached."
    return why


def _step_line(s: Step) -> str:
    """One timeline row: time · where · phase (or '(context)') · summary · [rules]."""
    e = s.event
    phase = s.phase if s.phase is not None else "(context)"
    rules = f"  [{', '.join(s.rules)}]" if s.rules else ""
    where = f"{e.source_file}:{e.line_no}"
    return f"    {e.timestamp:%H:%M:%S}  {where:<17} {phase:<9} {_event_summary(e)}{rules}"


def _incident_block(c: Correlation) -> list[str]:
    out = [f"[{c.severity.upper()}] {c.actor} — {_verdict(c)}"]
    items = _what_items(c)
    out.append(f"  What:  {items[0]}")
    out.extend(f"         {item}" for item in items[1:])  # align under "What:  "
    out.append(f"  When:  {c.start:%H:%M:%S} – {c.end:%H:%M:%S}")
    out.append(f"  Story: {_phase_chain(c.timeline)}")
    out.extend(_step_line(s) for s in c.timeline)
    out.append(f"  Why:   {_why(c)}")
    return out


def _dismissal_block(d: ResolvedDismissal) -> list[str]:
    out = [f"[REVIEWED] {d.label} — looks like {d.looks_like}"]
    for e in d.events:
        out.append(f"  Evidence: {e.source_file}:{e.line_no}  {_event_summary(e)}")
    out.append(f"  Reason:   {d.reason}")
    return out


# --- top-level -------------------------------------------------------------
def render_report(
    correlations: list[Correlation],
    dismissals: list[ResolvedDismissal],
    sources: list[str],
    parsed: int,
    skipped: int,
) -> str:
    """Render the full actionable report as one deterministic string."""
    lines = [
        "=== VARDA SECURITY ANALYSIS ===",
        f"Sources: {', '.join(sources)}",
        f"Parsed: {parsed} events  |  Skipped (malformed): {skipped}",
        "",
    ]

    if correlations:
        lines.append(f"Incidents: {len(correlations)} (severity-sorted)")
        lines.append("")
        for c in correlations:
            lines.extend(_incident_block(c))
            lines.append("")
    else:
        lines.append("Incidents: none")
        lines.append("")

    lines.append(REVIEWED_HEADER)
    if dismissals:
        for d in dismissals:
            lines.extend(_dismissal_block(d))
            lines.append("")
    else:
        lines.append("  (none)")
        lines.append("")

    return "\n".join(lines)


# --- JSON output (additive — same data model, machine-readable) ------------
def _matched_rules(c: Correlation) -> list[dict]:
    """Distinct ``{name, severity, description}`` rules behind an incident, in
    finding order (mirrors the text report's one-rule-per-line 'What')."""
    seen: set[str] = set()
    out: list[dict] = []
    for f in c.findings:
        if f.rule not in seen:
            seen.add(f.rule)
            out.append({"name": f.rule, "severity": f.severity, "description": f.description})
    return out


def render_json(
    correlations: list[Correlation],
    dismissals: list[ResolvedDismissal],
    sources: list[str],
    parsed: int,
    skipped: int,
) -> str:
    """Serialize the SAME data model as the text report to JSON, for CI/SIEM.

    Pure presentation, additive: no new detection or correlation. Verdict, story
    and per-event summaries reuse the exact text-report helpers (``_verdict`` /
    ``_phase_chain`` / ``_event_summary``); datetimes are ISO-8601 strings.
    ``max_severity`` is the highest incident severity (by ``SEVERITY_ORDER``), or
    ``null`` when there are no incidents.
    """
    max_severity = (
        max((c.severity for c in correlations), key=lambda s: SEVERITY_ORDER[s])
        if correlations
        else None
    )
    payload = {
        "tool": "varda",
        "summary": {
            "sources": list(sources),
            "events_parsed": parsed,
            "lines_skipped": skipped,
            "incidents": len(correlations),
            "max_severity": max_severity,
        },
        "incidents": [
            {
                "actor": c.actor,
                "severity": c.severity,
                "verdict": _verdict(c),
                "confirmed_breach": c.confirmed_breach,
                "cross_source": c.cross_source,
                "sources": list(c.sources),
                "start": c.start.isoformat(),
                "end": c.end.isoformat(),
                "story": _phase_chain(c.timeline),
                "matched_rules": _matched_rules(c),
                "timeline": [
                    {
                        "timestamp": s.event.timestamp.isoformat(),
                        "source": s.event.source_file,
                        "line": s.event.line_no,
                        "kind": s.event.kind,
                        "summary": _event_summary(s.event),
                        "phase": s.phase,
                        "rules": list(s.rules),
                    }
                    for s in c.timeline
                ],
            }
            for c in correlations
        ],
        "dismissals": [
            {
                "label": d.label,
                "looks_like": d.looks_like,
                "reason": d.reason,
                "evidence": [
                    {
                        "timestamp": e.timestamp.isoformat(),
                        "source": e.source_file,
                        "line": e.line_no,
                        "kind": e.kind,
                        "summary": _event_summary(e),
                    }
                    for e in d.events
                ],
            }
            for d in dismissals
        ],
    }
    return json.dumps(payload, indent=2)
