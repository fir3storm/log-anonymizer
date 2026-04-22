# SPDX-License-Identifier: Apache-2.0
"""Luhn checksum helpers."""

from __future__ import annotations

import re

_SEPARATOR_RE = re.compile(r"[\s-]+")


def is_luhn_valid(value: str) -> bool:
    """Return ``True`` when *value* is a 13-19 digit Luhn-valid number."""

    normalized = _SEPARATOR_RE.sub("", value)
    if not normalized.isdigit():
        return False
    if not 13 <= len(normalized) <= 19:
        return False

    total = 0
    for index, digit in enumerate(reversed(normalized)):
        number = int(digit)
        if index % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0
