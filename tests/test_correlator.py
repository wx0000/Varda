"""P3 correlation tests — table-driven, run against the REAL findings produced
by the REAL rules.yaml over the REAL sample-logs (no invented data).

Coverage contract (Golden Dataset IDs in CLAUDE.md):
  D1 — cross-file confirmed breach (web brute force + ssh failed->accepted).
  D2 — cross-file recon, explicitly NOT a breach (ssh enumeration, no success).
  single-source actors (D3 10.0.0.88, D4 172.16.0.20, D5 johndoe) stay intact.
  negatives — benign actors (deploy, 192.168.1.100 publickey login, F4 10.0.0.99,
              a browser IP) produce NO correlation; only D1 is a confirmed breach.
"""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from parser import Event, ParseStats, iter_events
from detector import detect, load_rules
from correlator import correlate, phase_of

REPO = Path(__file__).resolve().parent.parent
SAMPLE = REPO / "sample-logs"
RULES_PATH = REPO / "rules.yaml"


# --- fixtures: real events -> real findings -> real correlations -----------
@pytest.fixture(scope="module")
def events():
    evs: list[Event] = []
    for name in ("webserver.log", "auth.log"):
        stats = ParseStats()
        evs.extend(iter_events(SAMPLE / name, stats))
    return evs


@pytest.fixture(scope="module")
def rules():
    return load_rules(RULES_PATH)


@pytest.fixture(scope="module")
def findings(events, rules):
    return detect(events, rules)


@pytest.fixture(scope="module")
def correlations(findings, events):
    return correlate(findings, events)


# --- helpers ---------------------------------------------------------------
def corr_for(correlations, actor):
    return next((c for c in correlations if c.actor == actor), None)


def _ev(actor, kind, fields, second):
    """Construct a verbatim Event for isolated phase_of unit tests."""
    ts = datetime(2025, 7, 3, 10, 0, second, tzinfo=timezone.utc)
    return Event("test.log", second, "raw", ts, kind, actor, fields)


# === D1 — cross-file confirmed breach ======================================
def test_d1_cross_file_breach(correlations):
    # webserver brute force (L3-7) joined by IP with ssh Failed x4 -> Accepted
    # (auth L1-5) for 10.0.0.50 -> one confirmed breach.
    c = corr_for(correlations, "10.0.0.50")
    assert c is not None
    assert c.cross_source and c.confirmed_breach
    assert c.sources == ("auth.log", "webserver.log")
    kind_src = {(s.event.kind, s.event.source_file) for s in c.timeline}
    assert ("http_request", "webserver.log") in kind_src      # web side present
    assert ("ssh_auth_success", "auth.log") in kind_src       # auth side present
    assert "brute_force_login" in {f.rule for f in c.findings}
    labeled = {s.phase for s in c.timeline if s.phase is not None}
    assert {"attempt", "success"} <= labeled
    # the [preauth] connection-close stays in the timeline as UNLABELED context
    closed = [s for s in c.timeline if s.event.kind == "ssh_connection_closed"]
    assert len(closed) == 1 and closed[0].phase is None


# === D2 — cross-file recon, NOT a breach ===================================
def test_d2_cross_file_recon_not_breach(correlations):
    # web traversal/probing (L9-12) joined with ssh user-enumeration (auth L6-8,
    # all invalid users) for 203.0.113.5 -> correlated recon, no success.
    c = corr_for(correlations, "203.0.113.5")
    assert c is not None
    assert c.cross_source and not c.confirmed_breach
    invalid_fails = [
        s for s in c.timeline
        if s.event.kind == "ssh_auth_failure" and s.event.fields.get("invalid_user")
    ]
    assert len(invalid_fails) == 3
    assert all(s.event.source_file == "auth.log" for s in invalid_fails)
    assert any(
        s.event.kind == "http_request" and "path_traversal" in s.rules
        for s in c.timeline
    )
    assert {f.rule for f in c.findings} == {"path_traversal", "repeated_forbidden_access"}
    labeled = {s.phase for s in c.timeline if s.phase is not None}
    assert {"recon", "attempt"} <= labeled


# === single-source actors stay intact ======================================
@pytest.mark.parametrize("actor", ["10.0.0.88", "172.16.0.20", "johndoe"])
def test_single_source_intact(correlations, findings, actor):
    c = corr_for(correlations, actor)
    assert c is not None
    assert not c.cross_source
    assert len(c.sources) == 1
    expected = [f for f in findings if f.actor == actor]
    # same Finding objects, all present (Event/Finding hold a dict -> not
    # hashable, so compare by rule multiset + identity instead of set()).
    assert sorted(f.rule for f in c.findings) == sorted(f.rule for f in expected)
    assert {id(f) for f in c.findings} == {id(f) for f in expected}
    assert len(c.timeline) >= 1


def test_d3_two_findings_one_actor(correlations):
    # 10.0.0.88: both SQLi payloads (L14 UNION SELECT, L16 DROP TABLE).
    c = corr_for(correlations, "10.0.0.88")
    assert len(c.findings) == 2
    assert len(c.timeline) == 2


# === supporting / negative / unit ==========================================
def test_correlated_actor_set(correlations):
    assert {c.actor for c in correlations} == {
        "10.0.0.50", "203.0.113.5", "10.0.0.88", "172.16.0.20", "johndoe"
    }
    assert len(correlations) == 5


@pytest.mark.parametrize("actor", ["deploy", "192.168.1.100", "10.0.0.99", "192.168.1.10"])
def test_benign_actors_not_correlated(correlations, actor):
    # No finding -> no anchor -> no story. 192.168.1.100 is the trap: it owns an
    # ssh_auth_success (publickey, F2) but no finding, so it never correlates.
    assert corr_for(correlations, actor) is None


def test_confirmed_breach_only_d1(correlations):
    # The maturity signal: 192.168.1.100's publickey login does NOT become a
    # breach because it is never anchored on a finding. Only D1 confirms.
    assert {c.actor for c in correlations if c.confirmed_breach} == {"10.0.0.50"}


def test_ssh_context_pulled_in(correlations, findings):
    # Proves raw ssh events enter via correlate's second argument: 10.0.0.50's
    # timeline holds 6 auth.log events that are NOT findings.
    c = corr_for(correlations, "10.0.0.50")
    finding_keys = {(e.source_file, e.line_no) for f in findings for e in f.events}
    ctx = [
        s for s in c.timeline
        if s.event.source_file == "auth.log"
        and (s.event.source_file, s.event.line_no) not in finding_keys
    ]
    assert len(ctx) == 6  # 4 fail + 1 success + 1 closed
    assert sorted(s.event.kind for s in ctx) == (
        ["ssh_auth_failure"] * 4 + ["ssh_auth_success", "ssh_connection_closed"]
    )
    closed = [s for s in ctx if s.event.kind == "ssh_connection_closed"]
    assert closed[0].phase is None  # context, not lateral movement


def test_timeline_chronological(correlations):
    for c in correlations:
        ts = [s.event.timestamp for s in c.timeline]
        assert ts == sorted(ts)


def test_mixed_timeline_sorts(correlations):
    # Regression lock for the tz contract: a merged web+auth timeline must sort
    # without 'can't compare offset-naive and offset-aware'. Fails loud if a
    # future parser edit drops tz-awareness on either side.
    c = corr_for(correlations, "10.0.0.50")
    assert {s.event.source_file for s in c.timeline} == {"auth.log", "webserver.log"}
    ts = [s.event.timestamp for s in c.timeline]
    assert ts == sorted(ts)
    assert all(t.tzinfo is not None for t in ts)


def test_severity_is_max(correlations):
    # 203.0.113.5 mixes medium (repeated_forbidden_access) + high (path_traversal)
    # -> high. 172.16.0.20 is recon_path_scan only -> medium.
    assert corr_for(correlations, "172.16.0.20").severity == "medium"
    for actor in ("10.0.0.50", "203.0.113.5", "10.0.0.88", "johndoe"):
        assert corr_for(correlations, actor).severity == "high"


def test_phase_of_unit():
    assert phase_of(_ev("a", "ssh_auth_success", {}, 7), ()) == "success"
    assert phase_of(_ev("a", "ssh_auth_failure", {"invalid_user": True}, 9), ()) == "recon"
    assert phase_of(_ev("a", "ssh_auth_failure", {"invalid_user": False}, 3), ()) == "attempt"
    assert phase_of(_ev("a", "sudo_command", {"command": "x"}, 15), ()) == "lateral"
    assert phase_of(_ev("a", "ssh_connection_closed", {}, 25), ()) is None
    bf = ("brute_force_login",)
    assert phase_of(_ev("a", "http_request", {"uri": "/login", "status": 401}, 3), bf) == "attempt"
    assert phase_of(_ev("a", "http_request", {"uri": "/login", "status": 200}, 7), bf) == "success"
    assert phase_of(_ev("a", "http_request", {"uri": "/x", "status": 200}, 14), ("sqli_in_uri",)) == "attempt"
    assert phase_of(_ev("a", "http_request", {"uri": "/admin", "status": 403}, 9), ("repeated_forbidden_access",)) == "recon"
    assert phase_of(_ev("a", "http_request", {"uri": "/x", "status": 404}, 18), ("recon_path_scan",)) == "recon"


def test_no_findings_no_correlations(events):
    assert correlate([], events) == []
