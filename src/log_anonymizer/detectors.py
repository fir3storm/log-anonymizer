# SPDX-License-Identifier: Apache-2.0
"""Built-in detector functions."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from log_anonymizer.luhn import is_luhn_valid

Match = tuple[int, int, str, str]
Validator = Callable[[str], bool]

_IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:"
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,7}:|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|"
    r"[0-9A-Fa-f]{1,4}:(?:(?::[0-9A-Fa-f]{1,4}){1,6})|"
    r":(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)"
    r")(?![0-9A-Fa-f:])"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9.!#$%&'*+/^_`{|}~-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}\b")
_CREDIT_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_AWS_ACCESS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA|AROA|AIPA|ANPA|ANVA|AGPA)[0-9A-Z]{16}\b")
_AWS_SECRET_KEY_RE = re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+])")
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"
)
_OPENAI_API_KEY_RE = re.compile(
    r"\b(?:sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,})\b"
)
_SLACK_TOKEN_RE = re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xoxe-[A-Za-z0-9-]{10,})\b")
_STRIPE_KEY_RE = re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")
_DATABASE_URL_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis)://[^\s'\"]+:[^\s'\"]+@[^\s'\"]+",
    re.IGNORECASE,
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_BEARER_RE = re.compile(r"\bAuthorization:\s*Bearer\s+([A-Za-z0-9._~+/=-]+)(?=\s|$)", re.IGNORECASE)
_BASIC_AUTH_RE = re.compile(r"\bAuthorization:\s*Basic\s+([A-Za-z0-9+/=]+)(?=\s|$)", re.IGNORECASE)
_PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d\s().-]{6,14}\d(?!\w)")
_GCP_API_KEY_RE = re.compile(r"(?<![A-Za-z0-9_-])AIzaSy[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])")
_MAC_ADDRESS_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])"
)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b"
)
_IBAN_RE = re.compile(r"\b[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}\b")
_KV_SECRET_RE = re.compile(
    r"(?:password|passwd|secret|api_key|access_token|private_key|auth_token)\s*[:=]\s*[\"']?([^\s\"';,]+)",
    re.IGNORECASE,
)
_CIDR_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}/(?:[0-9]|[12]\d|3[0-2])\b"
)
_AZURE_CONNECTION_STRING_RE = re.compile(
    r"\bDefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[^;\s]+",
    re.IGNORECASE,
)
_AZURE_SAS_TOKEN_RE = re.compile(
    r"(?:[?&]?sv=\d{4}-\d{2}-\d{2}[^\s\"']*&sig=[A-Za-z0-9%._~+-]+|[?&]?sv=\d{4}-\d{2}-\d{2}&[^\s\"']+)"
)

__all__ = [
    "Match",
    "detect_aws_access_key_id",
    "detect_aws_secret_key",
    "detect_azure_connection_string",
    "detect_azure_sas_token",
    "detect_basic_auth",
    "detect_bearer",
    "detect_cidr",
    "detect_credit_card",
    "detect_database_url",
    "detect_email",
    "detect_gcp_api_key",
    "detect_github_token",
    "detect_iban",
    "detect_ipv4",
    "detect_ipv6",
    "detect_jwt",
    "detect_kv_secret",
    "detect_mac_address",
    "detect_openai_api_key",
    "detect_phone",
    "detect_private_key",
    "detect_slack_token",
    "detect_ssn",
    "detect_stripe_key",
    "detect_uuid",
]


def _iter_matches(
    text: str,
    pattern: re.Pattern[str],
    kind: str,
    *,
    validator: Validator | None = None,
) -> Iterator[Match]:
    for match in pattern.finditer(text):
        matched_text = match.group(0)
        if validator is not None and not validator(matched_text):
            continue
        yield match.start(), match.end(), kind, matched_text


def _iter_group_matches(
    text: str, pattern: re.Pattern[str], kind: str, group: int
) -> Iterator[Match]:
    for match in pattern.finditer(text):
        matched_text = match.group(group)
        yield match.start(group), match.end(group), kind, matched_text


def _is_plausible_phone_number(value: str) -> bool:
    digits = sum(character.isdigit() for character in value)
    return 8 <= digits <= 15


def detect_ipv4(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _IPV4_RE, "ipv4")


def detect_ipv6(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _IPV6_RE, "ipv6")


def detect_email(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _EMAIL_RE, "email")


def detect_credit_card(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _CREDIT_CARD_RE, "credit_card", validator=is_luhn_valid)


def detect_ssn(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _SSN_RE, "ssn")


def detect_aws_access_key_id(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _AWS_ACCESS_KEY_ID_RE, "aws_access_key_id")


def detect_aws_secret_key(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _AWS_SECRET_KEY_RE, "aws_secret_key")


def detect_github_token(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _GITHUB_TOKEN_RE, "github_token")


def detect_openai_api_key(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _OPENAI_API_KEY_RE, "openai_api_key")


def detect_slack_token(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _SLACK_TOKEN_RE, "slack_token")


def detect_stripe_key(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _STRIPE_KEY_RE, "stripe_key")


def detect_database_url(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _DATABASE_URL_RE, "database_url")


def detect_private_key(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _PRIVATE_KEY_RE, "private_key")


def detect_jwt(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _JWT_RE, "jwt")


def detect_bearer(text: str) -> Iterator[Match]:
    yield from _iter_group_matches(text, _BEARER_RE, "bearer", 1)


def detect_basic_auth(text: str) -> Iterator[Match]:
    yield from _iter_group_matches(text, _BASIC_AUTH_RE, "basic_auth", 1)


def detect_phone(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _PHONE_RE, "phone", validator=_is_plausible_phone_number)


def detect_gcp_api_key(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _GCP_API_KEY_RE, "gcp_api_key")


def detect_mac_address(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _MAC_ADDRESS_RE, "mac_address")


def detect_uuid(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _UUID_RE, "uuid")


def detect_iban(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _IBAN_RE, "iban")


def detect_kv_secret(text: str) -> Iterator[Match]:
    yield from _iter_group_matches(text, _KV_SECRET_RE, "kv_secret", 1)


def detect_cidr(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _CIDR_RE, "cidr")


def detect_azure_connection_string(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _AZURE_CONNECTION_STRING_RE, "azure_connection_string")


def detect_azure_sas_token(text: str) -> Iterator[Match]:
    yield from _iter_matches(text, _AZURE_SAS_TOKEN_RE, "azure_sas_token")

