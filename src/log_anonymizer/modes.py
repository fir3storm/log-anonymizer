# SPDX-License-Identifier: Apache-2.0
"""Anonymization mode strategies: redact / hash / placeholder."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Protocol


class Mode(Protocol):
    def render(self, matched_text: str, kind: str) -> str: ...


@dataclass
class RedactMode:
    def render(self, matched_text: str, kind: str) -> str:  # noqa: ARG002
        return f"[REDACTED:{kind.upper()}]"


@dataclass
class HashMode:
    def render(self, matched_text: str, kind: str) -> str:
        digest = hashlib.sha256(matched_text.encode("utf-8")).hexdigest()[:8]
        return f"[{kind.upper()}:{digest}]"


@dataclass
class PlaceholderMode:
    _counters: dict[str, int] = field(default_factory=dict)
    _known: dict[tuple[str, str], int] = field(default_factory=dict)

    def render(self, matched_text: str, kind: str) -> str:
        key = (kind, matched_text)
        if key not in self._known:
            self._counters[kind] = self._counters.get(kind, 0) + 1
            self._known[key] = self._counters[kind]
        return f"<<<{kind.upper()}_{self._known[key]}>>>"


def build_mode(name: str) -> Mode:
    if name == "redact":
        return RedactMode()
    if name == "hash":
        return HashMode()
    if name == "placeholder":
        return PlaceholderMode()
    raise ValueError(f"unknown mode: {name!r}")
