"""P2 detection tests — table-driven, run against the REAL shipped rules.yaml
and the REAL sample-logs (proving config drives behavior, not invented data).

Coverage contract (Golden Dataset IDs in CLAUDE.md):
  positives — one per D: D1 D2(traversal+probing) D3 D4 D5
  negatives — one per F: F1 (O'Brien != SQLi), F2 (deploy != sensitive),
              F4 (429 != brute force) — each as a "no finding at all" assertion.
"""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

import pytest

from parser import Event, ParseStats, iter_events
from detector import (
    apply_regex,
    apply_sequence,
    apply_threshold,
    detect,
    load_rules,
)

REPO = Path(__file__).resolve().parent.parent
SAMPLE = REPO / "sample-logs"
RULES_PATH = REPO / "rules.yaml"


# --- fixtures: real rules + real events ------------------------------------
@pytest.fixture(scope="module")
def rules():
    return load_rules(RULES_PATH)


@pytest.fixture(scope="module")
def events():
    """All events across both real log files (detection runs over the full
    stream; correlation across files by actor is P3, not exercised here)."""
    evs: list[Event] = []
    for name in ("webserver.log", "auth.log"):
        stats = ParseStats()
        evs.extend(iter_events(SAMPLE / name, stats))
    return evs


@pytest.fixture(scope="module")
def findings(events, rules):
    return detect(events, rules)


# --- helpers ---------------------------------------------------------------
def actors_for(findings, name):
    return {f.actor for f in findings if f.rule == name}


def findings_for_actor(findings, actor):
    return [f for f in findings if f.actor == actor]


def rule_by_name(rules, name):
    return next(r for r in rules if r["name"] == name)


def _ev(actor, kind, fields, second):
    """Construct a verbatim Event for isolated engine unit tests."""
    ts = datetime(2025, 7, 3, 10, 0, second, tzinfo=timezone.utc)
    return Event("test.log", second, "raw", ts, kind, actor, fields)


# === Positives — one per D (must DETECT) ===================================
def test_d1_brute_force(findings):
    # webserver L3-6 (401) -> L7 (200) on /login from 10.0.0.50.
    assert "10.0.0.50" in actors_for(findings, "brute_force_login")


def test_d3_sqli_two_distinct_payloads(findings):
    # L14 UNION SELECT + L16 DROP TABLE — "two distinct payloads".
    sqli = [f for f in findings if f.rule == "sqli_in_uri"]
    assert {f.actor for f in sqli} == {"10.0.0.88"}
    assert len(sqli) == 2


def test_d2_path_traversal(findings):
    # L12 /admin/../../../etc/passwd from 203.0.113.5.
    trav = [f for f in findings if f.rule == "path_traversal"]
    assert {f.actor for f in trav} == {"203.0.113.5"}
    assert "/etc/passwd" in trav[0].events[0].fields["uri"]


def test_d2_probing(findings):
    # L9-11 3x403 /admin* from 203.0.113.5.
    assert "203.0.113.5" in actors_for(findings, "repeated_forbidden_access")


def test_d4_recon_scan(findings):
    # L19-24 six distinct 403/404 paths from 172.16.0.20 within ~1s.
    assert "172.16.0.20" in actors_for(findings, "recon_path_scan")


def test_d5_sensitive_file_high(findings):
    # auth S9 cat /etc/shadow by johndoe. Severity = high (human override).
    sf = [f for f in findings if f.rule == "sensitive_file_access"]
    assert {f.actor for f in sf} == {"johndoe"}
    assert "/etc/shadow" in sf[0].events[0].fields["command"]
    assert sf[0].severity == "high"


# === Negatives — one per F (must NOT flag; the maturity signal) ============
def test_f1_obrien_not_sqli(findings):
    # L15 /search?q=O'Brien — apostrophe in a surname, not injection.
    assert "192.168.1.14" not in actors_for(findings, "sqli_in_uri")
    assert findings_for_actor(findings, "192.168.1.14") == []  # no finding at all


def test_f4_429_not_brute_force(findings):
    # L28-32 200x3,429x2 on /api/users — rate limiting, not failed auth.
    assert "10.0.0.99" not in actors_for(findings, "brute_force_login")
    assert findings_for_actor(findings, "10.0.0.99") == []  # no rule at all


def test_f2_deploy_not_flagged(findings):
    # auth S10 publickey + S11 systemctl restart nginx — legit admin op.
    assert "deploy" not in actors_for(findings, "sensitive_file_access")
    assert findings_for_actor(findings, "deploy") == []  # no rule at all


# === Engine / robustness ===================================================
def test_no_rules_no_findings(events):
    # Nothing is hardcoded: with an empty ruleset the engine finds nothing.
    assert detect(events, []) == []


def test_detect_does_not_crash_on_full_stream(events, rules):
    # Runs over the whole real stream (incl. the run around the skipped
    # malformed line, which the parser already dropped) without raising.
    detect(events, rules)


def test_orthogonality_probing_vs_recon(findings):
    # The two threshold rules never both fire on one IP.
    assert actors_for(findings, "repeated_forbidden_access") == {"203.0.113.5"}
    assert actors_for(findings, "recon_path_scan") == {"172.16.0.20"}


def test_config_drives_threshold(events, rules):
    # Proof thresholds live in YAML, not code: bump min_failures out of reach
    # and D1 disappears with NO engine change.
    bumped = deepcopy(rules)
    rule_by_name(bumped, "brute_force_login")["sequence"]["min_failures"] = 99
    assert "10.0.0.50" not in actors_for(detect(events, bumped), "brute_force_login")


# === Isolated engine unit tests (verbatim crafted lines) ===================
def test_regex_unit_sqli_fires_twice_obrien_silent(rules):
    rule = rule_by_name(rules, "sqli_in_uri")
    crafted = [
        _ev("a", "http_request", {"uri": "/search?q=' UNION SELECT * FROM users--", "status": 200}, 1),
        _ev("b", "http_request", {"uri": "/search?q=1; DROP TABLE users--", "status": 200}, 2),
        _ev("c", "http_request", {"uri": "/search?q=O'Brien", "status": 200}, 3),
    ]
    out = apply_regex(crafted, rule)
    assert {f.actor for f in out} == {"a", "b"}  # O'Brien (c) excluded


def test_sequence_unit_login_fires_api_silent(rules):
    rule = rule_by_name(rules, "brute_force_login")
    login = [_ev("attacker", "http_request", {"uri": "/login", "status": 401}, s) for s in (3, 4, 5, 6)]
    login.append(_ev("attacker", "http_request", {"uri": "/login", "status": 200}, 7))
    api = [_ev("limited", "http_request", {"uri": "/api/users", "status": 200}, s) for s in (22, 23, 24)]
    api += [_ev("limited", "http_request", {"uri": "/api/users", "status": 429}, s) for s in (25, 26)]
    out = apply_sequence(login + api, rule)
    assert {f.actor for f in out} == {"attacker"}  # path + 401-count both key out 'limited'


def test_threshold_unit_recon_burst_fires_three_paths_silent(rules):
    rule = rule_by_name(rules, "recon_path_scan")
    burst = [
        _ev("scanner", "http_request", {"uri": u, "status": 404}, 18)
        for u in ("/a", "/b", "/c", "/d", "/e", "/f")  # 6 distinct
    ]
    few = [
        _ev("prober", "http_request", {"uri": u, "status": 403}, 9)
        for u in ("/admin", "/admin/", "/admin/config")  # 3 distinct < 5
    ]
    out = apply_threshold(burst + few, rule)
    assert {f.actor for f in out} == {"scanner"}  # prober's 3 paths don't reach 5
