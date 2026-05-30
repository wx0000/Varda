"""Varda — log security analyzer.

Run shape (per CLAUDE.md):
    python analyze.py webserver.log auth.log [--config rules.yaml]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from parser import ParseStats, iter_events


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

    # P1 — parse each log file into normalized events. Detection is P2.
    summaries: list[tuple[str, ParseStats]] = []
    for path in args.logs:
        stats = ParseStats()
        for _event in iter_events(path, stats):
            pass  # P1 scope: drive the generator to populate stats; no detection yet
        summaries.append((path.name, stats))

    name_w = max((len(name) for name, _ in summaries), default=0)
    for name, stats in summaries:
        label = f"{name}:".ljust(name_w + 1)
        unit = "line" if stats.skipped == 1 else "lines"
        print(f"{label} {stats.parsed} events parsed, {stats.skipped} {unit} skipped")
    print("(no detection yet — P2)")

    # TODO(P2 — detection):   apply rules loaded from --config
    # TODO(P3 — correlation): join findings across files by source IP
    # TODO(P4 — report):      emit grouped, severity-sorted, actionable output
    return 0


if __name__ == "__main__":
    sys.exit(main())
