# SPDX-License-Identifier: Apache-2.0
"""Command-line entry point for log-anonymizer."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
from collections.abc import Iterable, Iterator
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
        "--hash-key",
        default=None,
        help="HMAC key for hash mode. Prefer --hash-key-env to avoid shell history.",
    )
    parser.add_argument(
        "--hash-key-env",
        default=None,
        help="Read the HMAC key for hash mode from this environment variable.",
    )
    parser.add_argument(
        "--hash-length",
        type=int,
        default=8,
        help="Hex digest characters for hash mode, 8-64 (default: 8).",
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
    input_paths = [Path(path) for path in args.input]
    output_path = Path(args.output) if args.output is not None else None

    if output_path is not None:
        same_paths = [
            input_path
            for input_path in input_paths
            if input_path.resolve() == output_path.resolve()
        ]
        if same_paths:
            print(
                f"error: refusing to use the same file for --input and --output: {same_paths[0]}",
                file=sys.stderr,
            )
            return 2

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
        hash_key = _resolve_hash_key(args)
        mode = build_mode(args.mode, hash_key=hash_key, hash_length=args.hash_length)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    with contextlib.ExitStack() as stack:
        sources: list[TextIO]
        if input_paths:
            sources = [stack.enter_context(open(path, encoding="utf-8")) for path in input_paths]
        else:
            sources = [sys.stdin]

        if args.dry_run:
            dest: TextIO | None = None
        elif args.output is None:
            dest = sys.stdout
        else:
            dest = stack.enter_context(open(output_path, "w", encoding="utf-8"))

        total_counts = anonymize_stream(_iter_sources_with_boundaries(sources), dest, rules, mode)

    if args.dry_run:
        _print_dry_run_summary(total_counts, args.format)

    return 0


def _resolve_hash_key(args: argparse.Namespace) -> bytes | None:
    hash_options_used = args.hash_key is not None or args.hash_key_env is not None
    hash_options_used = hash_options_used or args.hash_length != 8
    if args.mode != "hash" and hash_options_used:
        raise ValueError("--hash-* options require --mode hash")

    if args.hash_key is not None and args.hash_key_env is not None:
        raise ValueError("--hash-key and --hash-key-env cannot be used together")

    if args.hash_key_env is not None:
        value = os.environ.get(args.hash_key_env)
        if value is None:
            raise ValueError(f"environment variable {args.hash_key_env!r} is not set")
        if value == "":
            raise ValueError(f"environment variable {args.hash_key_env!r} is empty")
        return value.encode("utf-8")

    if args.hash_key is not None:
        if args.hash_key == "":
            raise ValueError("--hash-key cannot be empty")
        return args.hash_key.encode("utf-8")

    return None


def _iter_sources_with_boundaries(sources: Iterable[TextIO]) -> Iterator[str]:
    """Yield all source lines, adding a newline between adjacent file contents."""

    needs_boundary = False
    for source in sources:
        for line in source:
            if needs_boundary:
                yield "\n"
                needs_boundary = False
            yield line
            needs_boundary = not line.endswith("\n")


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
