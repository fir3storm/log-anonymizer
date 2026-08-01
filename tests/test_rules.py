from __future__ import annotations

from pathlib import Path

import pytest

from log_anonymizer.rules import builtin_rules, load_custom_rules, resolve_rules


class TestBuiltinRules:
    def test_orders_more_specific_rules_before_broader_ones(self) -> None:
        kinds = [rule.kind for rule in builtin_rules()]
        assert kinds.index("credit_card") < kinds.index("phone")
        assert kinds.index("bearer") < kinds.index("jwt")
        assert kinds.index("cidr") < kinds.index("ipv4")

    def test_marks_disabled_by_default_rules(self) -> None:
        rules = {rule.kind: rule for rule in builtin_rules()}
        assert not rules["aws_secret_key"].enabled_by_default
        assert not rules["kv_secret"].enabled_by_default
        assert rules["email"].enabled_by_default
        assert rules["gcp_api_key"].enabled_by_default
        assert rules["mac_address"].enabled_by_default
        assert rules["uuid"].enabled_by_default
        assert rules["iban"].enabled_by_default
        assert rules["cidr"].enabled_by_default
        assert rules["azure_connection_string"].enabled_by_default
        assert rules["azure_sas_token"].enabled_by_default

    def test_all_new_builtin_rules_registered(self) -> None:
        kinds = {rule.kind for rule in builtin_rules()}
        expected_new_kinds = {
            "gcp_api_key",
            "mac_address",
            "uuid",
            "iban",
            "kv_secret",
            "cidr",
            "azure_connection_string",
            "azure_sas_token",
        }
        assert expected_new_kinds.issubset(kinds)


class TestLoadCustomRules:
    def test_loads_custom_rules_from_toml(self, tmp_path: Path) -> None:
        rules_file = tmp_path / "rules.toml"
        rules_file.write_text(
            "[[rules]]\n"
            "name = 'internal-employee-id'\n"
            "pattern = '\\bEMP-\\d{6}\\b'\n"
            "kind = 'employee_id'\n",
            encoding="utf-8",
        )

        [rule] = load_custom_rules(rules_file)

        assert rule.name == "internal-employee-id"
        assert rule.kind == "employee_id"
        assert list(rule.detector("id=EMP-123456"))[0][3] == "EMP-123456"

    def test_rejects_rules_missing_required_fields(self, tmp_path: Path) -> None:
        rules_file = tmp_path / "rules.toml"
        rules_file.write_text("[[rules]]\nname = 'broken'\n", encoding="utf-8")

        with pytest.raises(ValueError, match="name, pattern, and kind"):
            load_custom_rules(rules_file)


class TestResolveRules:
    def test_applies_enable_disable_overrides(self, tmp_path: Path) -> None:
        rules_file = tmp_path / "rules.toml"
        rules_file.write_text(
            "[[rules]]\n"
            "name = 'internal-employee-id'\n"
            "pattern = '\\bEMP-\\d{6}\\b'\n"
            "kind = 'employee_id'\n",
            encoding="utf-8",
        )

        resolved = resolve_rules(
            rule_files=[rules_file],
            disable={"email"},
            enable={"aws_secret_key"},
        )
        kinds = [rule.kind for rule in resolved]

        assert "email" not in kinds
        assert "aws_secret_key" in kinds
        assert "employee_id" in kinds

    def test_rejects_unknown_enable_disable_requests(self) -> None:
        with pytest.raises(ValueError, match="unknown rule kinds"):
            resolve_rules(disable={"not_real"})
