"""P0 smoke test — verifies the CLI entrypoint exists and runs without error.

Real parser/detector/correlator tests land in P1–P3.
"""
from __future__ import annotations

import analyze


def test_entrypoint_is_callable() -> None:
    assert callable(analyze.main)


def test_main_runs_on_sample_logs() -> None:
    rc = analyze.main(["sample-logs/webserver.log", "sample-logs/auth.log"])
    assert rc == 1  # sample contains incidents → exit 1 (0 clean / 1 incidents / 2 error)
