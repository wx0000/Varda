"""Varda — log security analyzer.

Run shape (per CLAUDE.md):
    python analyze.py webserver.log auth.log [--config rules.yaml]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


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
    print(
        f"[scaffold-only] Varda P0 stub. "
        f"logs={[str(p) for p in args.logs]} config={args.config}. "
        f"No analysis performed yet.",
        file=sys.stderr,
    )
    # TODO(P1 — parsers):     parse each log file (Apache access + syslog)
    # TODO(P2 — detection):   apply rules loaded from --config
    # TODO(P3 — correlation): join findings across files by source IP
    # TODO(P4 — report):      emit grouped, severity-sorted, actionable output
    return 0


if __name__ == "__main__":
    sys.exit(main())
