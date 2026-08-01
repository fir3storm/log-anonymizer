from __future__ import annotations

import hashlib
import hmac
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


def test_cli_rejects_same_input_and_output_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    input_file = tmp_path / "log.txt"
    original = "user=alice@example.com\n"
    input_file.write_text(original, encoding="utf-8")

    exit_code = cli.main(["--input", str(input_file), "--output", str(input_file)])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "same file" in captured.err
    assert input_file.read_text(encoding="utf-8") == original


def test_cli_inserts_boundary_between_multiple_input_files(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    first = tmp_path / "first.log"
    second = tmp_path / "second.log"
    output_file = tmp_path / "out.log"
    first.write_text("first alice@example.com", encoding="utf-8")
    second.write_text("second bob@example.com\n", encoding="utf-8")
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    exit_code = cli.main(
        ["--input", str(first), "--input", str(second), "--output", str(output_file)]
    )

    assert exit_code == 0
    assert output_file.read_text(encoding="utf-8") == (
        "first [REDACTED:EMAIL]\nsecond [REDACTED:EMAIL]\n"
    )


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


def test_cli_hash_mode_can_use_key_from_environment(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("LOG_ANON_HASH_KEY", "secret-key")
    monkeypatch.setattr("sys.stdin", io.StringIO("alice@example.com\n"))
    expected_digest = hmac.new(
        b"secret-key",
        b"alice@example.com",
        hashlib.sha256,
    ).hexdigest()[:16]

    exit_code = cli.main(
        ["--mode", "hash", "--hash-key-env", "LOG_ANON_HASH_KEY", "--hash-length", "16"]
    )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert captured.out == f"[EMAIL:{expected_digest}]\n"


def test_cli_rejects_hash_options_without_hash_mode(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = cli.main(["--hash-key", "secret-key"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "--hash-* options require --mode hash" in captured.err


def test_cli_rejects_missing_hash_key_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("LOG_ANON_HASH_KEY", raising=False)

    exit_code = cli.main(["--mode", "hash", "--hash-key-env", "LOG_ANON_HASH_KEY"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "environment variable" in captured.err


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


def test_cli_in_place_editing_modifies_file(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text("user=alice@example.com ip=192.168.1.1\n", encoding="utf-8")

    exit_code = cli.main(["--input", str(log_file), "--in-place"])

    assert exit_code == 0
    content = log_file.read_text(encoding="utf-8")
    assert "[REDACTED:EMAIL]" in content
    assert "[REDACTED:IPV4]" in content
    assert "alice@example.com" not in content


def test_cli_in_place_editing_short_flag(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text("user=alice@example.com\n", encoding="utf-8")

    exit_code = cli.main(["--input", str(log_file), "-i"])

    assert exit_code == 0
    assert "[REDACTED:EMAIL]" in log_file.read_text(encoding="utf-8")


def test_cli_in_place_with_backup_ext(tmp_path: Path) -> None:
    log_file = tmp_path / "server.log"
    original_text = "secret_key=sk-12345678901234567890123456789012\n"
    log_file.write_text(original_text, encoding="utf-8")

    exit_code = cli.main(["--input", str(log_file), "-i", "--backup-ext", ".bak"])

    assert exit_code == 0
    assert "sk-123456" not in log_file.read_text(encoding="utf-8")

    backup_file = tmp_path / "server.log.bak"
    assert backup_file.exists()
    assert backup_file.read_text(encoding="utf-8") == original_text


def test_cli_in_place_with_backup_ext_without_dot(tmp_path: Path) -> None:
    log_file = tmp_path / "server.log"
    original_text = "ip=10.0.0.1\n"
    log_file.write_text(original_text, encoding="utf-8")

    exit_code = cli.main(["--input", str(log_file), "-i", "--backup-ext", "backup"])

    assert exit_code == 0
    backup_file = tmp_path / "server.log.backup"
    assert backup_file.exists()
    assert backup_file.read_text(encoding="utf-8") == original_text


def test_cli_in_place_rejects_stdin(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = cli.main(["--in-place"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "cannot read from stdin" in captured.err


def test_cli_in_place_rejects_output_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "app.log"
    out_file = tmp_path / "out.log"
    log_file.write_text("user=alice@example.com\n", encoding="utf-8")

    exit_code = cli.main(["--input", str(log_file), "-i", "--output", str(out_file)])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "cannot be used together" in captured.err


def test_cli_rejects_backup_ext_without_in_place(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text("user=alice@example.com\n", encoding="utf-8")

    exit_code = cli.main(["--input", str(log_file), "--backup-ext", ".bak"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "requires --in-place" in captured.err


def test_cli_recursive_directory_scanning(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    sub_dir = log_dir / "sub"
    sub_dir.mkdir(parents=True)

    log1 = log_dir / "app1.log"
    log2 = sub_dir / "app2.log"
    ignored = sub_dir / "ignored.txt"

    log1.write_text("alice@example.com\n", encoding="utf-8")
    log2.write_text("bob@example.com\n", encoding="utf-8")
    ignored.write_text("charlie@example.com\n", encoding="utf-8")

    out_file = tmp_path / "out.log"
    exit_code = cli.main(["--input", str(log_dir), "-r", "--output", str(out_file)])

    assert exit_code == 0
    content = out_file.read_text(encoding="utf-8")
    assert content.count("[REDACTED:EMAIL]") == 2
    assert "charlie@example.com" not in content


def test_cli_recursive_custom_glob(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()

    txt_file = log_dir / "data.txt"
    log_file = log_dir / "app.log"

    txt_file.write_text("user=alice@example.com\n", encoding="utf-8")
    log_file.write_text("user=bob@example.com\n", encoding="utf-8")

    out_file = tmp_path / "out.txt"
    exit_code = cli.main(
        ["--input", str(log_dir), "-r", "--glob", "*.txt", "--output", str(out_file)]
    )

    assert exit_code == 0
    content = out_file.read_text(encoding="utf-8")
    assert "[REDACTED:EMAIL]" in content
    assert "bob@example.com" not in content


def test_cli_rejects_directory_without_recursive_flag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = cli.main(["--input", str(tmp_path)])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "is a directory" in captured.err


def test_cli_parallel_jobs_in_place(tmp_path: Path) -> None:
    log1 = tmp_path / "log1.log"
    log2 = tmp_path / "log2.log"
    log1.write_text("alice@example.com\n", encoding="utf-8")
    log2.write_text("bob@example.com\n", encoding="utf-8")

    exit_code = cli.main(["--input", str(log1), "--input", str(log2), "-i", "-j", "2"])

    assert exit_code == 0
    assert "[REDACTED:EMAIL]" in log1.read_text(encoding="utf-8")
    assert "[REDACTED:EMAIL]" in log2.read_text(encoding="utf-8")


def test_cli_parallel_jobs_output_file(tmp_path: Path) -> None:
    log1 = tmp_path / "log1.log"
    log2 = tmp_path / "log2.log"
    out_file = tmp_path / "out.log"
    log1.write_text("alice@example.com\n", encoding="utf-8")
    log2.write_text("bob@example.com\n", encoding="utf-8")

    exit_code = cli.main(
        ["--input", str(log1), "--input", str(log2), "-j", "2", "--output", str(out_file)]
    )

    assert exit_code == 0
    content = out_file.read_text(encoding="utf-8")
    assert content.count("[REDACTED:EMAIL]") == 2


def test_cli_parallel_jobs_mapping_file(tmp_path: Path) -> None:
    log1 = tmp_path / "log1.log"
    log2 = tmp_path / "log2.log"
    map_file = tmp_path / "mapping.json"
    log1.write_text("alice@example.com\n", encoding="utf-8")
    log2.write_text("bob@example.com\n", encoding="utf-8")

    exit_code = cli.main(
        [
            "--input",
            str(log1),
            "--input",
            str(log2),
            "-i",
            "-j",
            "2",
            "--mode",
            "placeholder",
            "--mapping-file",
            str(map_file),
        ]
    )

    assert exit_code == 0
    assert map_file.exists()
    mapping_data = json.loads(map_file.read_text(encoding="utf-8"))
    assert len(mapping_data) == 2


def test_cli_rejects_invalid_jobs_count(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = cli.main(["-j", "0"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "--jobs must be at least 1" in captured.err


def test_cli_config_explicit_file(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    out_file = tmp_path / "out.log"
    log_file.write_text("user=alice@example.com\n", encoding="utf-8")

    config_file = tmp_path / "anon.toml"
    config_file.write_text('mode = "placeholder"\n', encoding="utf-8")

    exit_code = cli.main(
        ["--config", str(config_file), "--input", str(log_file), "--output", str(out_file)]
    )

    assert exit_code == 0
    assert "<<<EMAIL_1>>>" in out_file.read_text(encoding="utf-8")


def test_cli_config_explicit_file_missing(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = cli.main(["--config", "nonexistent_config.toml"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "configuration file not found" in captured.err


def test_cli_config_auto_detect_dot_log_anonymizer_toml(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    config_file = tmp_path / ".log-anonymizer.toml"
    config_file.write_text('allow-domains = ["example.com"]\n', encoding="utf-8")

    log_file = tmp_path / "app.log"
    out_file = tmp_path / "out.log"
    log_file.write_text("user=alice@example.com test@other.com\n", encoding="utf-8")

    exit_code = cli.main(["--input", str(log_file), "--output", str(out_file)])

    assert exit_code == 0
    content = out_file.read_text(encoding="utf-8")
    assert "alice@example.com" in content
    assert "[REDACTED:EMAIL]" in content


def test_cli_config_auto_detect_pyproject_toml(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        "[tool.log-anonymizer]\n" 'mode = "placeholder"\n',
        encoding="utf-8",
    )

    log_file = tmp_path / "app.log"
    out_file = tmp_path / "out.log"
    log_file.write_text("user=alice@example.com\n", encoding="utf-8")

    exit_code = cli.main(["--input", str(log_file), "--output", str(out_file)])

    assert exit_code == 0
    assert "<<<EMAIL_1>>>" in out_file.read_text(encoding="utf-8")


def test_cli_flag_overrides_config_defaults(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    config_file = tmp_path / ".log-anonymizer.toml"
    config_file.write_text('mode = "placeholder"\n', encoding="utf-8")

    log_file = tmp_path / "app.log"
    out_file = tmp_path / "out.log"
    log_file.write_text("user=alice@example.com\n", encoding="utf-8")

    exit_code = cli.main(["--mode", "redact", "--input", str(log_file), "--output", str(out_file)])

    assert exit_code == 0
    assert "[REDACTED:EMAIL]" in out_file.read_text(encoding="utf-8")
