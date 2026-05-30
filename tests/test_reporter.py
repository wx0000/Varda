"""P4 reporter tests — table-driven, over the REAL logs/rules (no invented data),
mirroring the test_correlator.py fixture chain events -> findings -> correlations.

Coverage:
  - resolve_dismissals grounds F1/F2/F4 in real log lines (F2 = BOTH deploy lines).
  - negative: a dismissal whose selector matches nothing is OMITTED (never fabricated).
  - consistency guard + weakness-#2 seam lock (192.168.1.14 / 10.0.0.88).
  - verdict: CONFIRMED BREACH for 10.0.0.50 (D1), NOT for 203.0.113.5 (D2).
  - context step renders "(context)" with no phase word (the [preauth] close).
  - determinism: render twice == identical.
"""
from pathlib import Path

import pytest

from correlator import correlate
from detector import detect, load_rules
from parser import ParseStats, iter_events
from reporter import (
    REVIEWED_HEADER,
    load_dismissals,
    render_report,
    resolve_dismissals,
)

REPO = Path(__file__).resolve().parent.parent
SAMPLE = REPO / "sample-logs"
RULES_PATH = REPO / "rules.yaml"


# --- fixtures: real events -> real findings -> real dismissals/report -------
@pytest.fixture(scope="module")
def events():
    evs = []
    for name in ("webserver.log", "auth.log"):
        stats = ParseStats()
        evs.extend(iter_events(SAMPLE / name, stats))
    return evs


@pytest.fixture(scope="module")
def findings(events):
    return detect(events, load_rules(RULES_PATH))


@pytest.fixture(scope="module")
def finding_actors(findings):
    return {f.actor for f in findings}


@pytest.fixture(scope="module")
def dismissals(events, finding_actors):
    return resolve_dismissals(events, load_dismissals(RULES_PATH), finding_actors)


@pytest.fixture(scope="module")
def report(events, findings, dismissals):
    correlations = correlate(findings, events)
    return render_report(
        correlations, dismissals, ["webserver.log", "auth.log"], len(events), 1
    )


def dismissal_for(dismissals, label):
    return next((d for d in dismissals if d.label == label), None)


# === grounding: the three benign traps resolve from REAL lines =============
def test_three_dismissals_grounded(dismissals):
    assert {d.label for d in dismissals} == {"192.168.1.14", "deploy", "10.0.0.99"}


def test_f1_obrien_evidence(dismissals):
    d = dismissal_for(dismissals, "192.168.1.14")
    assert len(d.events) == 1
    assert "O'Brien" in d.events[0].fields["uri"]  # grounded in the real line


def test_f2_deploy_shows_both_lines(dismissals):
    # the kind-less selector pulls BOTH the publickey login and the sudo command,
    # even though their actors differ (192.168.1.100 vs deploy).
    d = dismissal_for(dismissals, "deploy")
    assert sorted(e.kind for e in d.events) == ["ssh_auth_success", "sudo_command"]
    assert {e.actor for e in d.events} == {"192.168.1.100", "deploy"}


def test_f4_429_evidence(dismissals):
    d = dismissal_for(dismissals, "10.0.0.99")
    statuses = {e.fields["status"] for e in d.events}
    assert 429 in statuses and 401 not in statuses  # throttle, not failed auth


# === negative: never fabricate a dismissal for an absent pattern ===========
def test_unmatched_dismissal_is_omitted(events, finding_actors):
    ghost = [{
        "label": "ghost", "looks_like": "nothing",
        "selector": {"where": {"user": "ghost"}}, "reason": "n/a",
    }]
    assert resolve_dismissals(events, ghost, finding_actors) == []


# === consistency guard + weakness-#2 seam lock =============================
def test_guard_suppresses_flagged_actor(events, finding_actors):
    # 10.0.0.88 (SQLi) IS flagged. A dismissal whose evidence resolves to it must
    # be suppressed — an actor is never both flagged and dismissed.
    collide = [{
        "label": "10.0.0.88", "looks_like": "sqli",
        "selector": {"kind": "http_request", "where": {"ip": "10.0.0.88"}},
        "reason": "n/a",
    }]
    assert resolve_dismissals(events, collide, finding_actors) == []


def test_seam_obrien_resolves_as_dismissal_today(dismissals, finding_actors):
    # SEAM LOCK (design weakness #2): with the current NARROW SQLi rule, O'Brien's
    # IP owns no finding, so it lands as a dismissal — pinned here.
    # IF the SQLi rule were ever WIDENED to match the apostrophe, 192.168.1.14
    # would produce a finding, the consistency guard (test above) would fire, and
    # this actor would FLIP OUT of REVIEWED. That makes the guard's behavior
    # visible, not implicit. Deeper rule-level linkage stays README future-work.
    assert "192.168.1.14" not in finding_actors
    assert dismissal_for(dismissals, "192.168.1.14") is not None


# === verdict: D1 breach vs D2 attempted ====================================
def test_verdict_d1_breach_d2_attempted(report):
    incidents = report.split(REVIEWED_HEADER)[0]
    headers = [l for l in incidents.splitlines() if l.startswith("[")]
    d1 = next(l for l in headers if " 10.0.0.50 " in l)
    d2 = next(l for l in headers if " 203.0.113.5 " in l)
    assert "CONFIRMED BREACH" in d1
    assert "CONFIRMED BREACH" not in d2
    assert "attempted, no breach" in d2


# === context step: no phase claimed on the [preauth] close =================
def test_context_step_has_no_phase_word(report):
    close = next(l for l in report.splitlines() if "Connection closed" in l)
    assert "(context)" in close
    assert "success" not in close and "lateral" not in close


# === determinism ===========================================================
def test_render_is_deterministic(events, findings, dismissals):
    correlations = correlate(findings, events)
    args = (correlations, dismissals, ["webserver.log", "auth.log"], len(events), 1)
    assert render_report(*args) == render_report(*args)
