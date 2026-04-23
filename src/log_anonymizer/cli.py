# SPDX-License-Identifier: Apache-2.0
"""Command-line entry point for log-anonymizer."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from pathlib import Path
from typing import TextIO

from log_anonymizer import __version__
from log_anonymizer.anonymizer import anonymize_stream
from log_anonymizer.modes import build_mode
from log_anonymizer.rules import resolve_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-anonymizer",
        description=(
            "Redact PII and secrets from log files using regex-based detectors. "
            "All processing is local; nothing leaves your machine."
        ),
    )
    parser.add_argument(
        "--input",
        action="append",
        default=[],
        help="Input file path (may be repeated). Reads stdin when omitted.",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Output file path. Writes to stdout when omitted.",
    )
    parser.add_argument(
        "--mode",
        choices=["redact", "hash", "placeholder"],
        default="redact",
        help="How to replace each match (default: redact).",
    )
    parser.add_argument(
        "--rules",
        action="append",
        default=[],
        help="Path to a TOML file with custom rules (may be repeated).",
    )
    parser.add_argument(
        "--disable",
        action="append",
        default=[],
        help="Disable a built-in rule kind (may be repeated).",
    )
    parser.add_argument(
        "--enable",
        action="append",
        default=[],
        help="Enable an off-by-default rule kind (may be repeated).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Do not write anonymized output; print per-kind match counts only.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Affects the dry-run summary format only (default: text).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"log-anonymizer {__version__} — powered by Abhirup Guha",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        rules = resolve_rules(
            rule_files=[Path(path) for path in args.rules],
            disable=args.disable,
            enable=args.enable,
        )
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    try:
        mode = build_mode(args.mode)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    with contextlib.ExitStack() as stack:
        sources: list[TextIO]
        if args.input:
            sources = [stack.enter_context(open(path, encoding="utf-8")) for path in args.input]
        else:
            sources = [sys.stdin]

        if args.dry_run:
            dest: TextIO | None = None
        elif args.output is None:
            dest = sys.stdout
        else:
            dest = stack.enter_context(open(args.output, "w", encoding="utf-8"))

        total_counts: dict[str, int] = {}
        for source in sources:
            counts = anonymize_stream(source, dest, rules, mode)
            for kind, value in counts.items():
                total_counts[kind] = total_counts.get(kind, 0) + value

    if args.dry_run:
        _print_dry_run_summary(total_counts, args.format)

    return 0


def _print_dry_run_summary(counts: dict[str, int], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps({"counts": counts, "total": sum(counts.values())}, indent=2))
        return

    if not counts:
        print("(no matches)")
        return

    width = max(len(kind) for kind in counts)
    for kind in sorted(counts, key=lambda k: (-counts[k], k)):
        print(f"{kind.ljust(width)}  {counts[kind]}")
    print(f"{'total'.ljust(width)}  {sum(counts.values())}")


if __name__ == "__main__":
    sys.exit(main())
