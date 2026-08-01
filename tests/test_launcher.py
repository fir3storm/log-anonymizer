# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the interactive menu launcher."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from log_anonymizer.launcher import (
    action_anonymize_directory,
    action_anonymize_file,
    action_anonymize_text,
    action_search_mapping,
    action_view_config,
    action_view_detectors,
    prompt,
    prompt_mode,
)


def test_prompt_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("builtins.input", lambda prompt="": "")
    assert prompt("Test prompt", "default_val") == "default_val"


def test_prompt_custom_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("builtins.input", lambda prompt="": "custom_val")
    assert prompt("Test prompt", "default_val") == "custom_val"


def test_prompt_mode_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("builtins.input", lambda prompt="": "1")
    mode, key, length = prompt_mode()
    assert mode == "redact"
    assert key is None
    assert length == 8


def test_prompt_mode_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    inputs = iter(["2", "secret_key", "16"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))
    mode, key, length = prompt_mode()
    assert mode == "hash"
    assert key == b"secret_key"
    assert length == 16


def test_action_view_detectors(capsys: pytest.CaptureFixture[str]) -> None:
    action_view_detectors()
    captured = capsys.readouterr()
    assert "BUILT-IN DETECTORS & RULES" in captured.out
    assert "credit_card" in captured.out
    assert "email" in captured.out


def test_action_view_config(capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    action_view_config()
    captured = capsys.readouterr()
    assert "ACTIVE CONFIGURATION" in captured.out

    cfg = tmp_path / ".log-anonymizer.toml"
    cfg.write_text("mode = 'hash'\n", encoding="utf-8")
    action_view_config()
    captured = capsys.readouterr()
    assert "mode = 'hash'" in captured.out


def test_action_search_mapping(capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    map_file = tmp_path / "map.json"
    map_file.write_text(json.dumps({"<<<EMAIL_1>>>": "alice@example.com"}), encoding="utf-8")

    inputs = iter([str(map_file), "alice"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))

    action_search_mapping()
    captured = capsys.readouterr()
    assert "<<<EMAIL_1>>>" in captured.out
    assert "alice@example.com" in captured.out


def test_action_anonymize_text(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    inputs = iter([
        "2026-08-01 User alice@example.com logged in",
        "END",
        "1",  # redact mode
        "",   # allowed domains
        "",   # allowed IPs
        "n",   # do not export mapping
    ])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))

    action_anonymize_text()
    captured = capsys.readouterr()
    assert "[REDACTED:EMAIL]" in captured.out
