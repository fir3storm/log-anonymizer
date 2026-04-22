from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from log_anonymizer import cli


def test_cli_redacts_stdin_by_default(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("user=alice@example.com ip=10.0.0.5\n"),
    )

    exit_code = cli.main([])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "[REDACTED:EMAIL]" in captured.out
    assert "[REDACTED:IPV4]" in captured.out
    assert "alice@example.com" not in captured.out
    assert "10.0.0.5" not in captured.out


def test_cli_writes_to_output_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    input_file = tmp_path / "log.txt"
    input_file.write_text("ip=10.0.0.5\n", encoding="utf-8")
    output_file = tmp_path / "out.txt"
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    exit_code = cli.main(["--input", str(input_file), "--output", str(output_file)])

    assert exit_code == 0
    assert "[REDACTED:IPV4]" in output_file.read_text(encoding="utf-8")
    captured = capsys.readouterr()
    assert captured.out == ""  # output redirected to file


def test_cli_dry_run_prints_text_summary_without_rewriting(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("alice@example.com 10.0.0.5\nbob@example.com\n"),
    )

    exit_code = cli.main(["--dry-run"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "email" in captured.out
    assert "ipv4" in captured.out
    assert "alice@example.com" not in captured.out
    assert "[REDACTED" not in captured.out


def test_cli_dry_run_json_emits_structured_summary(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("a@b.co 10.0.0.1\n"),
    )

    exit_code = cli.main(["--dry-run", "--format", "json"])

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert payload["counts"] == {"email": 1, "ipv4": 1}
    assert payload["total"] == 2


def test_cli_placeholder_mode_keeps_referential_integrity(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("login alice@example.com\nlogout alice@example.com\n"),
    )

    exit_code = cli.main(["--mode", "placeholder"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert captured.out.count("<<<EMAIL_1>>>") == 2


def test_cli_disable_flag_suppresses_built_in_rule(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("alice@example.com 10.0.0.5\n"),
    )

    exit_code = cli.main(["--disable", "email"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "alice@example.com" in captured.out  # email not redacted
    assert "[REDACTED:IPV4]" in captured.out


def test_cli_custom_toml_rules_are_applied(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rules_file = tmp_path / "rules.toml"
    rules_file.write_text(
        "[[rules]]\n"
        'name = "employee-id"\n'
        'pattern = "\\\\bEMP-\\\\d{6}\\\\b"\n'
        'kind = "employee_id"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("sys.stdin", io.StringIO("user=EMP-123456\n"))

    exit_code = cli.main(["--rules", str(rules_file)])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "[REDACTED:EMPLOYEE_ID]" in captured.out
    assert "EMP-123456" not in captured.out


def test_cli_unknown_rule_name_exits_two(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = cli.main(["--disable", "not_a_real_rule"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "unknown rule kinds" in captured.err


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])

    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    assert "log-anonymizer" in captured.out
