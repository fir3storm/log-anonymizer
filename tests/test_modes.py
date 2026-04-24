from __future__ import annotations

import hashlib
import hmac

import pytest

from log_anonymizer.modes import HashMode, PlaceholderMode, RedactMode, build_mode


class TestRedactMode:
    def test_returns_uppercase_kind_token(self) -> None:
        assert RedactMode().render("alice@example.com", "email") == "[REDACTED:EMAIL]"

    def test_kind_is_independent_of_matched_text(self) -> None:
        mode = RedactMode()
        assert mode.render("one", "ipv4") == "[REDACTED:IPV4]"
        assert mode.render("two", "ipv4") == "[REDACTED:IPV4]"


class TestHashMode:
    def test_renders_first_eight_sha256_chars(self) -> None:
        expected_digest = hashlib.sha256(b"alice@example.com").hexdigest()[:8]
        assert HashMode().render("alice@example.com", "email") == f"[EMAIL:{expected_digest}]"

    def test_same_input_produces_same_token(self) -> None:
        mode = HashMode()
        first = mode.render("10.0.0.1", "ipv4")
        second = mode.render("10.0.0.1", "ipv4")
        assert first == second

    def test_keyed_hash_uses_hmac_sha256(self) -> None:
        expected_digest = hmac.new(
            b"secret-key",
            b"alice@example.com",
            hashlib.sha256,
        ).hexdigest()[:8]

        assert HashMode(key=b"secret-key").render("alice@example.com", "email") == (
            f"[EMAIL:{expected_digest}]"
        )

    def test_digest_length_is_configurable(self) -> None:
        expected_digest = hashlib.sha256(b"alice@example.com").hexdigest()[:16]

        assert HashMode(digest_length=16).render("alice@example.com", "email") == (
            f"[EMAIL:{expected_digest}]"
        )

    def test_rejects_unsafe_digest_lengths(self) -> None:
        with pytest.raises(ValueError, match="digest length"):
            HashMode(digest_length=7)


class TestPlaceholderMode:
    def test_assigns_monotonically_increasing_index_per_kind(self) -> None:
        mode = PlaceholderMode()
        assert mode.render("10.0.0.1", "ipv4") == "<<<IPV4_1>>>"
        assert mode.render("10.0.0.2", "ipv4") == "<<<IPV4_2>>>"
        assert mode.render("alice@example.com", "email") == "<<<EMAIL_1>>>"

    def test_same_matched_text_reuses_index(self) -> None:
        mode = PlaceholderMode()
        first = mode.render("10.0.0.1", "ipv4")
        second = mode.render("10.0.0.1", "ipv4")
        assert first == second == "<<<IPV4_1>>>"

    def test_different_kinds_for_same_text_get_separate_counters(self) -> None:
        mode = PlaceholderMode()
        assert mode.render("abc", "ipv4") == "<<<IPV4_1>>>"
        assert mode.render("abc", "email") == "<<<EMAIL_1>>>"


class TestBuildMode:
    def test_builds_each_supported_mode(self) -> None:
        assert isinstance(build_mode("redact"), RedactMode)
        assert isinstance(build_mode("hash"), HashMode)
        assert isinstance(build_mode("placeholder"), PlaceholderMode)

    def test_builds_keyed_hash_mode(self) -> None:
        mode = build_mode("hash", hash_key=b"secret-key", hash_length=16)

        assert isinstance(mode, HashMode)
        assert mode.key == b"secret-key"
        assert mode.digest_length == 16

    def test_rejects_unknown_mode(self) -> None:
        with pytest.raises(ValueError, match="unknown mode"):
            build_mode("bogus")
