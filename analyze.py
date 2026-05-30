"""Varda — log security analyzer.

Run shape (per CLAUDE.md):
    python analyze.py webserver.log auth.log [--config rules.yaml]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from correlator import Step, correlate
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


def _phase_chain(timeline: tuple[Step, ...]) -> str:
    """Compact ordered phase chain for the interim dump: labeled steps only
    (unlabeled context skipped), consecutive repeats collapsed (attempt×8 →
    success×2). The full narrated story is P4."""
    labeled = [s.phase for s in timeline if s.phase is not None]
    if not labeled:
        return "(context only)"
    runs: list[list] = []
    for phase in labeled:
        if runs and runs[-1][0] == phase:
            runs[-1][1] += 1
        else:
            runs.append([phase, 1])
    return " → ".join(p if n == 1 else f"{p}×{n}" for p, n in runs)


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

    # P3 — correlation. Join findings across files by actor (source IP, or
    # username for sudo) into one attack story each, pulling in ssh context.
    # Terse interim dump (one line per correlation); the grouped, narrated,
    # "why NOT flagged" report is P4.
    correlations = correlate(findings, all_events)
    print()
    if not correlations:
        print("no correlations")
    else:
        n = len(correlations)
        print(f"{n} correlation{'' if n == 1 else 's'} (interim — full report is P4):")
        for c in correlations:
            flags = "/".join(
                name for name, on in (
                    ("cross", c.cross_source), ("breach", c.confirmed_breach)
                ) if on
            ) or "-"
            span = f"{c.start:%H:%M:%S}–{c.end:%H:%M:%S}"
            nf = len(c.findings)
            print(
                f"  [{c.severity:<6}] {c.actor:<15} {flags:<12} "
                f"{nf} finding{'' if nf == 1 else 's'}  {span}  {_phase_chain(c.timeline)}"
            )

    # TODO(P4 — report): emit grouped, severity-sorted, actionable output
    #                    (incl. the visible "why NOT flagged" dismissals).
    return 0


if __name__ == "__main__":
    sys.exit(main())
