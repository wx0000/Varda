"""Varda — log security analyzer.

Run shape (per CLAUDE.md):
    python analyze.py webserver.log auth.log [--config rules.yaml]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from correlator import correlate
from detector import detect, load_rules
from parser import Event, ParseStats, iter_events
from reporter import load_dismissals, render_report, resolve_dismissals


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="analyze.py",
        description="Detect security incidents across one or more log files.",
    )
    parser.add_argument(
        "logs",
        nargs="+",
        type=Path,
        help="One or more log files to analyze (e.g. webserver.log auth.log).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("rules.yaml"),
        help="Path to detection rules YAML (default: rules.yaml).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    # P1 — parse each log file into normalized events.
    summaries: list[tuple[str, ParseStats]] = []
    all_events: list[Event] = []
    for path in args.logs:
        stats = ParseStats()
        all_events.extend(iter_events(path, stats))
        summaries.append((path.name, stats))

    # P2 — detection. Rules (thresholds/patterns/severities) come from --config.
    rules = load_rules(args.config)
    findings = detect(all_events, rules)

    # P3 — correlation. Join findings across files by actor (source IP, or
    # username for sudo) into one attack story each, pulling in ssh context.
    correlations = correlate(findings, all_events)

    # P4 — report. Resolve the config-driven "why NOT flagged" dismissals
    # (evidence-grounded; suppressed for any actor that produced a finding), then
    # render the grouped, severity-sorted, actionable report.
    dismissals = resolve_dismissals(
        all_events, load_dismissals(args.config), {f.actor for f in findings}
    )
    sources = [name for name, _ in summaries]
    parsed = sum(stats.parsed for _, stats in summaries)
    skipped = sum(stats.skipped for _, stats in summaries)
    print(render_report(correlations, dismissals, sources, parsed, skipped))
    return 0


if __name__ == "__main__":
    sys.exit(main())
