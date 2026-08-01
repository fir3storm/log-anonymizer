# SPDX-License-Identifier: Apache-2.0
"""Rule registry and custom rule loading."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from log_anonymizer.detectors import (
    Match,
    detect_aws_access_key_id,
    detect_aws_secret_key,
    detect_azure_connection_string,
    detect_azure_sas_token,
    detect_basic_auth,
    detect_bearer,
    detect_cidr,
    detect_credit_card,
    detect_database_url,
    detect_email,
    detect_gcp_api_key,
    detect_github_token,
    detect_iban,
    detect_ipv4,
    detect_ipv6,
    detect_jwt,
    detect_kv_secret,
    detect_mac_address,
    detect_openai_api_key,
    detect_phone,
    detect_private_key,
    detect_slack_token,
    detect_ssn,
    detect_stripe_key,
    detect_uuid,
)

Detector = Callable[[str], Iterator[Match]]


@dataclass(frozen=True)
class Rule:
    name: str
    kind: str
    detector: Detector
    enabled_by_default: bool = True


_BUILTIN_RULE_DEFINITIONS: tuple[tuple[str, str, Detector, bool], ...] = (
    # Order matters: more specific rules before broader ones so overlap
    # resolution keeps the more meaningful match.
    ("credit_card", "credit_card", detect_credit_card, True),
    ("bearer", "bearer", detect_bearer, True),
    ("basic_auth", "basic_auth", detect_basic_auth, True),
    ("database_url", "database_url", detect_database_url, True),
    ("azure_connection_string", "azure_connection_string", detect_azure_connection_string, True),
    ("azure_sas_token", "azure_sas_token", detect_azure_sas_token, True),
    ("private_key", "private_key", detect_private_key, True),
    ("aws_access_key_id", "aws_access_key_id", detect_aws_access_key_id, True),
    ("gcp_api_key", "gcp_api_key", detect_gcp_api_key, True),
    ("github_token", "github_token", detect_github_token, True),
    ("openai_api_key", "openai_api_key", detect_openai_api_key, True),
    ("slack_token", "slack_token", detect_slack_token, True),
    ("stripe_key", "stripe_key", detect_stripe_key, True),
    ("aws_secret_key", "aws_secret_key", detect_aws_secret_key, False),
    ("kv_secret", "kv_secret", detect_kv_secret, False),
    ("jwt", "jwt", detect_jwt, True),
    ("uuid", "uuid", detect_uuid, True),
    ("iban", "iban", detect_iban, True),
    ("mac_address", "mac_address", detect_mac_address, True),
    ("ssn", "ssn", detect_ssn, True),
    ("email", "email", detect_email, True),
    ("ipv6", "ipv6", detect_ipv6, True),
    ("cidr", "cidr", detect_cidr, True),
    ("ipv4", "ipv4", detect_ipv4, True),
    ("phone", "phone", detect_phone, True),
)


def builtin_rules() -> list[Rule]:
    return [
        Rule(name=name, kind=kind, detector=detector, enabled_by_default=enabled)
        for name, kind, detector, enabled in _BUILTIN_RULE_DEFINITIONS
    ]


def load_custom_rules(path: Path) -> list[Rule]:
    content = Path(path).read_text(encoding="utf-8")
    data = tomllib.loads(content)
    raw_rules = data.get("rules", [])
    rules: list[Rule] = []
    for raw in raw_rules:
        missing = {"name", "pattern", "kind"} - raw.keys()
        if missing:
            raise ValueError(
                f"custom rule requires name, pattern, and kind (missing: {sorted(missing)})"
            )
        rules.append(
            Rule(
                name=str(raw["name"]),
                kind=str(raw["kind"]),
                detector=_compile_detector(str(raw["pattern"]), str(raw["kind"])),
            )
        )
    return rules


def resolve_rules(
    rule_files: Iterable[Path] = (),
    disable: Iterable[str] = (),
    enable: Iterable[str] = (),
) -> list[Rule]:
    all_builtins = builtin_rules()
    builtin_by_kind = {rule.kind: rule for rule in all_builtins}
    disable_set = set(disable)
    enable_set = set(enable)

    unknown = (disable_set | enable_set) - builtin_by_kind.keys()
    if unknown:
        raise ValueError(f"unknown rule kinds: {sorted(unknown)}")

    active_kinds = {rule.kind for rule in all_builtins if rule.enabled_by_default}
    active_kinds -= disable_set
    active_kinds |= enable_set

    active = [rule for rule in all_builtins if rule.kind in active_kinds]

    for rule_file in rule_files:
        active.extend(load_custom_rules(Path(rule_file)))

    return active


def _compile_detector(pattern: str, kind: str) -> Detector:
    compiled = re.compile(pattern)

    def detector(text: str) -> Iterator[Match]:
        for match in compiled.finditer(text):
            yield match.start(), match.end(), kind, match.group(0)

    return detector
