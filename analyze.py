"""Varda — log security analyzer.

Run shape (per CLAUDE.md):
    python analyze.py webserver.log auth.log [--config rules.yaml]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from detector import detect, load_rules
from parser import Event, ParseStats, iter_events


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

    name_w = max((len(name) for name, _ in summaries), default=0)
    for name, stats in summaries:
        label = f"{name}:".ljust(name_w + 1)
        unit = "line" if stats.skipped == 1 else "lines"
        print(f"{label} {stats.parsed} events parsed, {stats.skipped} {unit} skipped")

    # P2 — detection. Rules (thresholds/patterns/severities) come from --config.
    # This is a terse interim dump (rule · severity · actor · evidence line);
    # the grouped, severity-sorted, actionable report is P4.
    rules = load_rules(args.config)
    findings = detect(all_events, rules)
    print()
    if not findings:
        print("no findings")
    else:
        n = len(findings)
        print(f"{n} finding{'' if n == 1 else 's'} (interim — full report is P4):")
        for f in findings:
            ev = f.events[0]
            print(
                f"  [{f.severity:<6}] {f.rule:<25} {f.actor:<15} "
                f"{ev.source_file}:{ev.line_no}"
            )

    # TODO(P3 — correlation): join findings across files by source IP
    # TODO(P4 — report):      emit grouped, severity-sorted, actionable output
    return 0


if __name__ == "__main__":
    sys.exit(main())
