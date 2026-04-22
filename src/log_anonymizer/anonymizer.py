# SPDX-License-Identifier: Apache-2.0
"""Stream-based anonymizer that applies rules + modes line-by-line."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import TextIO

from log_anonymizer.detectors import Match
from log_anonymizer.modes import Mode
from log_anonymizer.rules import Rule


def anonymize_line(line: str, rules: Iterable[Rule], mode: Mode) -> tuple[str, list[Match]]:
    all_matches: list[Match] = []
    for rule in rules:
        all_matches.extend(rule.detector(line))

    # Sort by (start asc, length desc) so that when two rules tie on start, the
    # longer (more specific) match wins. Stable sort preserves rule order on
    # exact ties.
    all_matches.sort(key=lambda match: (match[0], -(match[1] - match[0])))

    kept: list[Match] = []
    for match in all_matches:
        if not kept or match[0] >= kept[-1][1]:
            kept.append(match)

    if not kept:
        return line, []

    pieces: list[str] = []
    cursor = 0
    for start, end, kind, matched_text in kept:
        pieces.append(line[cursor:start])
        pieces.append(mode.render(matched_text, kind))
        cursor = end
    pieces.append(line[cursor:])
    return "".join(pieces), kept


def anonymize_stream(
    source: Iterable[str],
    dest: TextIO | None,
    rules: Iterable[Rule],
    mode: Mode,
) -> dict[str, int]:
    """Anonymize each line from *source*.

    If *dest* is not None, the rewritten lines are written there. When *dest*
    is None (dry-run), no output is written; only the per-kind match counts
    are returned.
    """

    rule_list = list(rules)
    counts: dict[str, int] = {}
    for line in source:
        rewritten, matches = anonymize_line(line, rule_list, mode)
        for match in matches:
            counts[match[2]] = counts.get(match[2], 0) + 1
        if dest is not None:
            dest.write(rewritten)
    return counts


def iter_text(source: TextIO) -> Iterator[str]:
    yield from source
