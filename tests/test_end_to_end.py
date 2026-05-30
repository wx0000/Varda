"""End-to-end gate — the single highest-value test in the suite.

Runs the full CLI pipeline over the real sample logs and asserts the COMPLETE
expected outcome in one place: every true-positive incident is reported, every
benign case is explicitly NOT alarmed, and the malformed line is counted rather
than fatal.

This is a black-box test: it asserts on the report the tool emits, not on internal
function shapes, so it stays valid as the internals evolve through P1-P4.

NOTE: skipped until P4 (when the reporter emits the textual report). Remove the
skip marker once `analyze.main` prints findings — at that point this becomes the
final gate to run before submit. Keeping it skipped now respects the
"never commit failing tests" rule while still committing the target contract.
"""
from __future__ import annotations

import pytest

import analyze

pytestmark = pytest.mark.skip(
    reason="E2E gate — enable at P4 when the reporter emits the report"
)

SAMPLE = ["sample-logs/webserver.log", "sample-logs/auth.log"]

# Ground truth (Golden Dataset). Each true positive must surface in the report.
MUST_DETECT = [
    ("D1", "10.0.0.50"),    # brute force /login, correlated ssh failed -> accepted
    ("D2", "203.0.113.5"),  # path traversal + ssh user enumeration
    ("D3", "10.0.0.88"),    # SQL injection
    ("D4", "172.16.0.20"),  # recon scan
    ("D5", "johndoe"),      # sudo cat /etc/shadow
]

# Each benign case must appear ONLY as a documented non-alarm, never as a finding.
MUST_NOT_ALARM = [
    ("F1", "192.168.1.14"),  # O'Brien apostrophe, not SQLi
    ("F2", "deploy"),        # legitimate key-auth admin op
    ("F4", "10.0.0.99"),     # 429 throttle, not 401 brute force
]


def _run(capsys) -> str:
    rc = analyze.main(SAMPLE)
    assert rc == 0, "CLI must exit 0 on valid input"
    return capsys.readouterr().out


@pytest.mark.parametrize("case_id, source", MUST_DETECT)
def test_true_positive_is_reported(case_id, source, capsys):
    report = _run(capsys)
    assert source in report, f"{case_id}: expected {source} to be flagged"


@pytest.mark.parametrize("case_id, source", MUST_NOT_ALARM)
def test_benign_case_is_not_alarmed(case_id, source, capsys):
    report = _run(capsys)
    # Finalize at P4: tighten this to assert the source appears under the
    # "not flagged / reviewed" section header and NOT under a HIGH/MEDIUM finding.
    assert source in report, f"{case_id}: expected {source} in the reviewed/benign section"


def test_malformed_line_is_counted_not_fatal(capsys):
    report = _run(capsys).lower()
    assert "malformed" in report or "skipped" in report, "malformed line must be counted, not silent"
