from __future__ import annotations

import io
import json
from pathlib import Path

from log_anonymizer import Anonymizer
from log_anonymizer.anonymizer import anonymize_json_line, anonymize_line, anonymize_stream
from log_anonymizer.modes import PlaceholderMode, RedactMode
from log_anonymizer.rules import resolve_rules


def test_anonymize_line_redacts_email_and_ipv4() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = "user=alice@example.com ip=10.0.0.5"

    rewritten, matches = anonymize_line(line, rules, mode)

    assert "[REDACTED:EMAIL]" in rewritten
    assert "[REDACTED:IPV4]" in rewritten
    assert "alice@example.com" not in rewritten
    assert "10.0.0.5" not in rewritten
    assert {match[2] for match in matches} == {"email", "ipv4"}


def test_anonymize_line_preserves_non_secret_text() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = "INFO request completed in 12ms"

    rewritten, matches = anonymize_line(line, rules, mode)

    assert rewritten == line
    assert matches == []


def test_placeholder_preserves_referential_integrity_across_lines() -> None:
    rules = resolve_rules()
    mode = PlaceholderMode()
    source = io.StringIO(
        "first alice@example.com logged in from 10.0.0.5\n"
        "second alice@example.com logged in from 10.0.0.5\n"
        "third bob@example.com logged in from 10.0.0.6\n"
    )
    dest = io.StringIO()

    counts = anonymize_stream(source, dest, rules, mode)

    lines = dest.getvalue().splitlines()
    assert "<<<EMAIL_1>>>" in lines[0]
    assert "<<<EMAIL_1>>>" in lines[1]  # same email → same placeholder
    assert "<<<EMAIL_2>>>" in lines[2]  # different email → next placeholder
    assert "<<<IPV4_1>>>" in lines[0]
    assert "<<<IPV4_1>>>" in lines[1]  # same ip → same placeholder
    assert "<<<IPV4_2>>>" in lines[2]
    assert counts == {"email": 3, "ipv4": 3}


def test_credit_card_match_wins_over_phone_on_same_digits() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = "card=4111 1111 1111 1111"

    rewritten, matches = anonymize_line(line, rules, mode)

    kinds = [match[2] for match in matches]
    assert "credit_card" in kinds
    assert "phone" not in kinds
    assert "[REDACTED:CREDIT_CARD]" in rewritten


def test_bearer_match_wins_over_jwt_inside_authorization_header() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig_value"

    rewritten, matches = anonymize_line(line, rules, mode)

    kinds = [match[2] for match in matches]
    assert "bearer" in kinds
    assert "jwt" not in kinds
    assert rewritten == "Authorization: Bearer [REDACTED:BEARER]"


def test_database_url_match_wins_over_email_inside_url() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = "db=postgres://user:pass@example.com/app"

    rewritten, matches = anonymize_line(line, rules, mode)

    kinds = [match[2] for match in matches]
    assert kinds == ["database_url"]
    assert rewritten == "db=[REDACTED:DATABASE_URL]"


def test_cidr_match_wins_over_ipv4_on_subnet() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = "subnet=192.168.1.0/24"

    rewritten, matches = anonymize_line(line, rules, mode)

    kinds = [match[2] for match in matches]
    assert kinds == ["cidr"]
    assert rewritten == "subnet=[REDACTED:CIDR]"


def test_dry_run_returns_counts_without_writing() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    source = io.StringIO("alice@example.com 10.0.0.5\nbob@example.com\n")

    counts = anonymize_stream(source, None, rules, mode)

    assert counts == {"email": 2, "ipv4": 1}


def test_allowlist_domains_skips_matching_emails() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = "allowed=alice@example.com redacted=bob@other.com"

    rewritten, matches = anonymize_line(line, rules, mode, allow_domains={"example.com"})

    assert "alice@example.com" in rewritten
    assert "[REDACTED:EMAIL]" in rewritten
    assert "bob@other.com" not in rewritten
    assert len(matches) == 1
    assert matches[0][3] == "bob@other.com"


def test_allowlist_domains_with_leading_at_symbol() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = "allowed=alice@example.com redacted=bob@other.com"

    rewritten, _ = anonymize_line(line, rules, mode, allow_domains={"@example.com"})

    assert "alice@example.com" in rewritten
    assert "[REDACTED:EMAIL]" in rewritten


def test_allowlist_ips_skips_matching_ips() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = "loopback=127.0.0.1 external=10.0.0.5"

    rewritten, matches = anonymize_line(line, rules, mode, allow_ips={"127.0.0.1"})

    assert "127.0.0.1" in rewritten
    assert "[REDACTED:IPV4]" in rewritten
    assert "10.0.0.5" not in rewritten
    assert len(matches) == 1
    assert matches[0][3] == "10.0.0.5"


def test_anonymize_json_line_processes_string_fields() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = '{"email": "alice@example.com", "ip": "10.0.0.5", "status": 200}\n'

    res = anonymize_json_line(line, rules, mode)
    assert res is not None
    rewritten_str, matches = res

    parsed = json.loads(rewritten_str)
    assert parsed["email"] == "[REDACTED:EMAIL]"
    assert parsed["ip"] == "[REDACTED:IPV4]"
    assert parsed["status"] == 200
    assert len(matches) == 2


def test_anonymize_json_line_filtered_by_keys() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    line = '{"user": {"email": "alice@example.com"}, "ip": "10.0.0.5"}\n'

    res = anonymize_json_line(line, rules, mode, json_keys=["user.email"])
    assert res is not None
    rewritten_str, matches = res

    parsed = json.loads(rewritten_str)
    assert parsed["user"]["email"] == "[REDACTED:EMAIL]"
    assert parsed["ip"] == "10.0.0.5"  # untouched
    assert len(matches) == 1


def test_anonymize_json_line_returns_none_for_non_json() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    assert anonymize_json_line("plain text line", rules, mode) is None
    assert anonymize_json_line("12345", rules, mode) is None


def test_anonymizer_class_high_level_api(tmp_path: Path) -> None:
    anon = Anonymizer(
        mode="placeholder",
        allow_domains=["example.com"],
        allow_ips=["127.0.0.1"],
    )

    text = "alice@example.com 127.0.0.1 bob@other.com 10.0.0.5"
    res = anon.anonymize_text(text)
    assert "alice@example.com" in res
    assert "127.0.0.1" in res
    assert "<<<EMAIL_1>>>" in res
    assert "<<<IPV4_1>>>" in res

    mapping = anon.get_mapping()
    assert mapping["<<<EMAIL_1>>>"] == "bob@other.com"
    assert mapping["<<<IPV4_1>>>"] == "10.0.0.5"

    src = tmp_path / "in.log"
    dst = tmp_path / "out.log"
    map_file = tmp_path / "map.json"
    src.write_text("user=charlie@other.com\n", encoding="utf-8")

    counts = anon.anonymize_file(src, dst)
    anon.save_mapping(map_file)

    assert counts == {"email": 1}
    assert "<<<EMAIL_2>>>" in dst.read_text(encoding="utf-8")
    assert map_file.exists()

