# SPDX-License-Identifier: Apache-2.0
"""Stream-based anonymizer that applies rules + modes line-by-line or JSON object structure."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, TextIO

from log_anonymizer.detectors import Match
from log_anonymizer.modes import Mode, RedactMode, build_mode
from log_anonymizer.rules import Rule, resolve_rules


def _filter_matches(
    matches: list[Match],
    allow_domains: Iterable[str] | None,
    allow_ips: Iterable[str] | None,
) -> list[Match]:
    if not allow_domains and not allow_ips:
        return matches

    domain_set = {d.lstrip("@").lower() for d in allow_domains} if allow_domains else set()
    ip_set = {ip.strip().lower() for ip in allow_ips} if allow_ips else set()

    filtered: list[Match] = []
    for match in matches:
        start, end, kind, matched_text = match
        if kind == "email" and domain_set:
            if "@" in matched_text:
                domain = matched_text.rsplit("@", 1)[1].lower()
                if domain in domain_set:
                    continue
        elif kind in ("ipv4", "ipv6") and ip_set:
            if matched_text.strip().lower() in ip_set:
                continue
        filtered.append(match)

    return filtered


def _should_process_json_key(path: str, json_keys_set: set[str] | None) -> bool:
    if json_keys_set is None:
        return True
    if not path:
        return True
    if path in json_keys_set:
        return True
    clean_path = re.sub(r"\[\d+\]", "", path)
    if clean_path in json_keys_set:
        return True
    key_name = clean_path.rsplit(".", 1)[-1]
    if key_name in json_keys_set:
        return True
    return False


def _anonymize_json_node(
    node: Any,
    path: str,
    rules: list[Rule],
    mode: Mode,
    json_keys_set: set[str] | None,
    allow_domains: Iterable[str] | None,
    allow_ips: Iterable[str] | None,
    all_matches: list[Match],
) -> Any:
    if isinstance(node, str):
        if _should_process_json_key(path, json_keys_set):
            rewritten, matches = anonymize_line(
                node,
                rules,
                mode,
                allow_domains=allow_domains,
                allow_ips=allow_ips,
            )
            all_matches.extend(matches)
            return rewritten
        return node
    elif isinstance(node, dict):
        new_dict: dict[str, Any] = {}
        for k, v in node.items():
            child_path = f"{path}.{k}" if path else str(k)
            new_dict[k] = _anonymize_json_node(
                v,
                child_path,
                rules,
                mode,
                json_keys_set,
                allow_domains,
                allow_ips,
                all_matches,
            )
        return new_dict
    elif isinstance(node, list):
        new_list: list[Any] = []
        for idx, item in enumerate(node):
            child_path = f"{path}[{idx}]" if path else f"[{idx}]"
            new_list.append(
                _anonymize_json_node(
                    item,
                    child_path,
                    rules,
                    mode,
                    json_keys_set,
                    allow_domains,
                    allow_ips,
                    all_matches,
                )
            )
        return new_list
    else:
        return node


def anonymize_json_line(
    line: str,
    rules: Iterable[Rule],
    mode: Mode,
    *,
    json_keys: Iterable[str] | None = None,
    allow_domains: Iterable[str] | None = None,
    allow_ips: Iterable[str] | None = None,
) -> tuple[str, list[Match]] | None:
    """Parse *line* as JSON and recursively anonymize string fields.

    Returns (rewritten_json_str, matches) if valid JSON object/array, or None
    if *line* is not valid JSON object/array.
    """
    try:
        data = json.loads(line)
    except (json.JSONDecodeError, ValueError, TypeError):
        return None

    if not isinstance(data, (dict, list)):
        return None

    rule_list = list(rules)
    json_keys_set = set(json_keys) if json_keys is not None else None
    all_matches: list[Match] = []

    new_data = _anonymize_json_node(
        data,
        "",
        rule_list,
        mode,
        json_keys_set,
        allow_domains,
        allow_ips,
        all_matches,
    )

    newline = ""
    if line.endswith("\r\n"):
        newline = "\r\n"
    elif line.endswith("\n"):
        newline = "\n"

    return json.dumps(new_data, ensure_ascii=False) + newline, all_matches


def anonymize_line(
    line: str,
    rules: Iterable[Rule],
    mode: Mode,
    *,
    allow_domains: Iterable[str] | None = None,
    allow_ips: Iterable[str] | None = None,
    json_keys: Iterable[str] | None = None,
    parse_json: bool = False,
) -> tuple[str, list[Match]]:
    """Anonymize a single text or JSON log line."""
    if parse_json or json_keys is not None:
        json_result = anonymize_json_line(
            line,
            rules,
            mode,
            json_keys=json_keys,
            allow_domains=allow_domains,
            allow_ips=allow_ips,
        )
        if json_result is not None:
            return json_result

    all_matches: list[Match] = []
    for rule in rules:
        all_matches.extend(rule.detector(line))

    all_matches = _filter_matches(all_matches, allow_domains, allow_ips)

    # Sort by (start asc, length desc) so that when two rules tie on start, the
    # longer (more specific) match wins. Stable sort preserves rule order on
    # exact ties.
    all_matches.sort(key=lambda match: (match[0], -(match[1] - match[0])))

    kept: list[Match] = []
    for match in all_matches:
        if not kept or match[0] >= kept[-1][1]:
            kept.append(match)

    if not kept:
        return line, []

    pieces: list[str] = []
    cursor = 0
    for start, end, kind, matched_text in kept:
        pieces.append(line[cursor:start])
        pieces.append(mode.render(matched_text, kind))
        cursor = end
    pieces.append(line[cursor:])
    return "".join(pieces), kept


def anonymize_stream(
    source: Iterable[str],
    dest: TextIO | None,
    rules: Iterable[Rule],
    mode: Mode,
    *,
    allow_domains: Iterable[str] | None = None,
    allow_ips: Iterable[str] | None = None,
    json_keys: Iterable[str] | None = None,
    parse_json: bool = False,
) -> dict[str, int]:
    """Anonymize each line from *source*.

    If *dest* is not None, the rewritten lines are written there. When *dest*
    is None (dry-run), no output is written; only the per-kind match counts
    are returned.
    """

    rule_list = list(rules)
    counts: dict[str, int] = {}
    for line in source:
        rewritten, matches = anonymize_line(
            line,
            rule_list,
            mode,
            allow_domains=allow_domains,
            allow_ips=allow_ips,
            json_keys=json_keys,
            parse_json=parse_json,
        )
        for match in matches:
            counts[match[2]] = counts.get(match[2], 0) + 1
        if dest is not None:
            dest.write(rewritten)
    return counts


def iter_text(source: TextIO) -> Iterator[str]:
    yield from source


class Anonymizer:
    """High-level API for log anonymization."""

    def __init__(
        self,
        mode: str | Mode = "redact",
        rules: Iterable[Rule] | None = None,
        disable: Iterable[str] | None = None,
        enable: Iterable[str] | None = None,
        allow_domains: Iterable[str] | None = None,
        allow_ips: Iterable[str] | None = None,
        hash_key: bytes | None = None,
        hash_length: int = 8,
        json_keys: Iterable[str] | None = None,
        parse_json: bool = False,
    ) -> None:
        if isinstance(mode, str):
            self.mode: Mode = build_mode(mode, hash_key=hash_key, hash_length=hash_length)
        else:
            self.mode = mode

        if rules is not None:
            self.rules = list(rules)
        else:
            self.rules = resolve_rules(disable=disable or (), enable=enable or ())

        self.allow_domains = set(allow_domains) if allow_domains is not None else None
        self.allow_ips = set(allow_ips) if allow_ips is not None else None
        self.json_keys = set(json_keys) if json_keys is not None else None
        self.parse_json = parse_json

    def anonymize_text(self, text: str) -> str:
        lines = text.splitlines(keepends=True)
        if not lines:
            return ""
        output: list[str] = []
        for line in lines:
            rewritten, _ = anonymize_line(
                line,
                self.rules,
                self.mode,
                allow_domains=self.allow_domains,
                allow_ips=self.allow_ips,
                json_keys=self.json_keys,
                parse_json=self.parse_json,
            )
            output.append(rewritten)
        return "".join(output)

    def anonymize_file(self, src_path: str | Path, dst_path: str | Path) -> dict[str, int]:
        src_p = Path(src_path)
        dst_p = Path(dst_path)
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        with src_p.open("r", encoding="utf-8") as src, dst_p.open("w", encoding="utf-8") as dst:
            return anonymize_stream(
                src,
                dst,
                self.rules,
                self.mode,
                allow_domains=self.allow_domains,
                allow_ips=self.allow_ips,
                json_keys=self.json_keys,
                parse_json=self.parse_json,
            )

    def get_mapping(self) -> dict[str, str]:
        return self.mode.get_mapping()

    def save_mapping(self, path: str | Path) -> None:
        self.mode.save_mapping(path)

