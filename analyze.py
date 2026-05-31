"""Varda — log security analyzer.

Run shape (per CLAUDE.md):
    python analyze.py sample-logs/webserver.log sample-logs/auth.log [--config rules.yaml]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from correlator import correlate
from detector import detect, load_rules
from parser import Event, ParseStats, iter_events
from reporter import load_dismissals, render_json, render_report, resolve_dismissals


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
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Report format: human-readable text (default) or JSON for CI/SIEM.",
    )
    return parser.parse_args(argv)


def _fail(context: object, reason: object) -> int:
    """Print one clean error line to stderr and signal the I/O/config exit code (2)."""
    print(f"error: {context}: {reason}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    """Exit codes: 0 = no incidents (clean), 1 = incidents found, 2 = I/O/config error.

    Bad input never reaches the user as a traceback: a missing/unreadable log or
    config, a directory passed as a log, malformed YAML, or a rule/dismissal
    validation failure each print ONE ``error: <path>: <reason>`` line to stderr
    and exit 2.
    """
    args = parse_args(argv)

    # P1 — parse each log file into normalized events. iter_events opens the file
    # lazily, so a missing log / directory / permission error surfaces here.
    summaries: list[tuple[str, ParseStats]] = []
    all_events: list[Event] = []
    for path in args.logs:
        stats = ParseStats()
        try:
            all_events.extend(iter_events(path, stats))
        except OSError as e:
            return _fail(e.filename or path, e.strerror or e)
        summaries.append((path.name, stats))

    # P2/P4 config — load + validate rules and dismissals from --config. read_text
    # raises OSError (missing/unreadable), safe_load raises YAMLError (malformed),
    # validation raises ValueError (bad rule/dismissal). All become a clean exit 2.
    try:
        rules = load_rules(args.config)
        dismissals_cfg = load_dismissals(args.config)
    except OSError as e:
        return _fail(e.filename or args.config, e.strerror or e)
    except yaml.YAMLError as e:
        return _fail(args.config, f"invalid YAML: {e}")
    except ValueError as e:
        return _fail(args.config, e)

    # P2 — detection. Rules (thresholds/patterns/severities) come from --config.
    findings = detect(all_events, rules)

    # P3 — correlation. Join findings across files by actor (source IP, or
    # username for sudo) into one attack story each, pulling in ssh context.
    correlations = correlate(findings, all_events)

    # P4 — report. Resolve the config-driven "why NOT flagged" dismissals
    # (evidence-grounded; suppressed for any actor that produced a finding), then
    # render the grouped, severity-sorted, actionable report.
    dismissals = resolve_dismissals(
        all_events, dismissals_cfg, {f.actor for f in findings}
    )
    sources = [name for name, _ in summaries]
    parsed = sum(stats.parsed for _, stats in summaries)
    skipped = sum(stats.skipped for _, stats in summaries)

    if args.format == "json":
        print(render_json(correlations, dismissals, sources, parsed, skipped))
    else:
        print(render_report(correlations, dismissals, sources, parsed, skipped))

    return 1 if correlations else 0


if __name__ == "__main__":
    sys.exit(main())
