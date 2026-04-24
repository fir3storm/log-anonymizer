from __future__ import annotations

import io

from log_anonymizer.anonymizer import anonymize_line, anonymize_stream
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


def test_dry_run_returns_counts_without_writing() -> None:
    rules = resolve_rules()
    mode = RedactMode()
    source = io.StringIO("alice@example.com 10.0.0.5\nbob@example.com\n")

    counts = anonymize_stream(source, None, rules, mode)

    assert counts == {"email": 2, "ipv4": 1}
