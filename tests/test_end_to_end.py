"""End-to-end gate — the single highest-value test in the suite.

Runs the full CLI pipeline over the real sample logs and asserts the COMPLETE
expected outcome in one place: every true-positive incident is reported, every
benign case is explicitly NOT alarmed (it appears under the reviewed section and
never as a finding), and the malformed line is counted rather than fatal.

Black-box: it asserts on the report the tool emits, split into an incidents
region and a reviewed region by ``reporter.REVIEWED_HEADER`` — an IMPORTED
constant, so the split point can never silently desync from the rendered header.

Actors are matched by EXACT token equality against the ``[TAG] <actor> — …``
header grammar, never by substring. A bare ``ip in report`` would false-pass on
substrings (e.g. ``192.168.1.10`` ⊂ ``192.168.1.100``, which the deploy dismissal
prints); exact set membership on the header token removes that hazard.
"""
from __future__ import annotations

import json

import pytest

import analyze
from reporter import REVIEWED_HEADER

SAMPLE = ["sample-logs/webserver.log", "sample-logs/auth.log"]

# Ground truth (Golden Dataset). Each true positive must be a flagged incident.
MUST_DETECT = [
    ("D1", "10.0.0.50"),    # brute force /login, correlated ssh failed -> accepted
    ("D2", "203.0.113.5"),  # path traversal + ssh user enumeration
    ("D3", "10.0.0.88"),    # SQL injection
    ("D4", "172.16.0.20"),  # recon scan
    ("D5", "johndoe"),      # sudo cat /etc/shadow
]

# Each benign case must appear ONLY under the reviewed section, never as a finding.
MUST_NOT_ALARM = [
    ("F1", "192.168.1.14"),  # O'Brien apostrophe, not SQLi
    ("F2", "deploy"),        # legitimate key-auth admin op
    ("F4", "10.0.0.99"),     # 429 throttle, not 401 brute force
]

_INCIDENT_TAGS = ("[HIGH]", "[MEDIUM]", "[LOW]")


def _actor_of(header_line: str) -> str:
    """Header grammar is ``[TAG] <actor> — <text>`` → the token after the tag."""
    return header_line.split(maxsplit=2)[1]


def _regions(capsys) -> tuple[str, set[str], set[str]]:
    rc = analyze.main(SAMPLE)
    assert rc == 1, "CLI must exit 1 when incidents are found (0 clean / 1 incidents / 2 error)"
    report = capsys.readouterr().out

    incidents_text, sep, reviewed_text = report.partition(REVIEWED_HEADER)
    assert sep, "report must contain the reviewed-section sentinel"

    incident_actors = {
        _actor_of(l) for l in incidents_text.splitlines()
        if l.startswith(_INCIDENT_TAGS)
    }
    reviewed_actors = {
        _actor_of(l) for l in reviewed_text.splitlines()
        if l.startswith("[REVIEWED]")
    }
    return report, incident_actors, reviewed_actors


@pytest.mark.parametrize("case_id, source", MUST_DETECT)
def test_true_positive_is_reported(case_id, source, capsys):
    _, incident_actors, _ = _regions(capsys)
    assert source in incident_actors, f"{case_id}: {source} must be a flagged incident"


@pytest.mark.parametrize("case_id, source", MUST_NOT_ALARM)
def test_benign_case_is_not_alarmed(case_id, source, capsys):
    _, incident_actors, reviewed_actors = _regions(capsys)
    assert source in reviewed_actors, f"{case_id}: {source} must be under the reviewed section"
    assert source not in incident_actors, f"{case_id}: {source} must NOT be flagged as an incident"


def test_malformed_line_is_counted_not_fatal(capsys):
    report, _, _ = _regions(capsys)
    assert "skipped" in report.lower(), "malformed line must be counted, not silent"


def test_json_output_carries_the_same_findings(capsys):
    """The --format json path serializes the same data model: every true positive
    is an incident, the dismissals survive, and the summary agrees with the text."""
    rc = analyze.main(SAMPLE + ["--format", "json"])
    assert rc == 1, "incidents present → exit 1 regardless of output format"

    payload = json.loads(capsys.readouterr().out)  # asserts the output is valid JSON
    incident_actors = {i["actor"] for i in payload["incidents"]}
    for case_id, source in MUST_DETECT:
        assert source in incident_actors, f"{case_id}: {source} missing from JSON incidents"

    assert payload["summary"]["max_severity"] == "high"
    assert len(payload["dismissals"]) == 3
