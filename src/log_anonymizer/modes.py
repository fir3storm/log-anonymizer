# SPDX-License-Identifier: Apache-2.0
"""Anonymization mode strategies: redact / hash / placeholder."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol


class Mode(Protocol):
    def render(self, matched_text: str, kind: str) -> str: ...
    def get_mapping(self) -> dict[str, str]: ...
    def save_mapping(self, path: str | Path) -> None: ...


@dataclass
class RedactMode:
    def render(self, matched_text: str, kind: str) -> str:  # noqa: ARG002
        return f"[REDACTED:{kind.upper()}]"

    def get_mapping(self) -> dict[str, str]:
        return {}

    def save_mapping(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.get_mapping(), indent=2), encoding="utf-8")


@dataclass
class HashMode:
    key: bytes | None = None
    digest_length: int = 8
    _mapping: dict[str, str] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if not 8 <= self.digest_length <= 64:
            raise ValueError("hash digest length must be between 8 and 64 characters")

    def render(self, matched_text: str, kind: str) -> str:
        value = matched_text.encode("utf-8")
        if self.key is None:
            digest = hashlib.sha256(value).hexdigest()
        else:
            digest = hmac.new(self.key, value, hashlib.sha256).hexdigest()
        digest = digest[: self.digest_length]
        token = f"[{kind.upper()}:{digest}]"
        with self._lock:
            self._mapping[token] = matched_text
        return token

    def get_mapping(self) -> dict[str, str]:
        with self._lock:
            return dict(self._mapping)

    def save_mapping(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.get_mapping(), indent=2), encoding="utf-8")


@dataclass
class PlaceholderMode:
    _counters: dict[str, int] = field(default_factory=dict)
    _known: dict[tuple[str, str], int] = field(default_factory=dict)
    _mapping: dict[str, str] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def render(self, matched_text: str, kind: str) -> str:
        with self._lock:
            key = (kind, matched_text)
            if key not in self._known:
                self._counters[kind] = self._counters.get(kind, 0) + 1
                self._known[key] = self._counters[kind]
            placeholder = f"<<<{kind.upper()}_{self._known[key]}>>>"
            self._mapping[placeholder] = matched_text
            return placeholder

    def get_mapping(self) -> dict[str, str]:
        with self._lock:
            return dict(self._mapping)

    def save_mapping(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.get_mapping(), indent=2), encoding="utf-8")


def build_mode(name: str, *, hash_key: bytes | None = None, hash_length: int = 8) -> Mode:
    if name == "redact":
        return RedactMode()
    if name == "hash":
        return HashMode(key=hash_key, digest_length=hash_length)
    if name == "placeholder":
        return PlaceholderMode()
    raise ValueError(f"unknown mode: {name!r}")


