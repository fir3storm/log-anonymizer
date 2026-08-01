# SPDX-License-Identifier: Apache-2.0
"""Command-line entry point for log-anonymizer."""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import tomllib
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, TextIO

from log_anonymizer import __version__
from log_anonymizer.anonymizer import anonymize_stream
from log_anonymizer.modes import Mode, build_mode
from log_anonymizer.rules import Rule, resolve_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-anonymizer",
        description=(
            "Redact PII and secrets from log files using regex-based detectors. "
            "All processing is local; nothing leaves your machine."
        ),
    )
    parser.add_argument(
        "--input",
        action="append",
        default=[],
        help="Input file or directory path (may be repeated). Reads stdin when omitted.",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Output file path. Writes to stdout when omitted.",
    )
    parser.add_argument(
        "-i",
        "--in-place",
        action="store_true",
        default=False,
        help="Modify input files in-place atomically.",
    )
    parser.add_argument(
        "--backup-ext",
        type=str,
        default=None,
        help="Backup extension for in-place editing (e.g. .bak).",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        default=False,
        help="Recursively process directories specified in --input.",
    )
    parser.add_argument(
        "--glob",
        type=str,
        default="*.log",
        help="Glob pattern for recursive directory scanning (default: *.log).",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=1,
        help="Number of parallel worker processes for processing multiple files (default: 1).",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to configuration file (.log-anonymizer.toml or pyproject.toml).",
    )
    parser.add_argument(
        "--mode",
        choices=["redact", "hash", "placeholder"],
        default="redact",
        help="How to replace each match (default: redact).",
    )
    parser.add_argument(
        "--hash-key",
        default=None,
        help="HMAC key for hash mode. Prefer --hash-key-env to avoid shell history.",
    )
    parser.add_argument(
        "--hash-key-env",
        default=None,
        help="Read the HMAC key for hash mode from this environment variable.",
    )
    parser.add_argument(
        "--hash-length",
        type=int,
        default=8,
        help="Hex digest characters for hash mode, 8-64 (default: 8).",
    )
    parser.add_argument(
        "--rules",
        action="append",
        default=[],
        help="Path to a TOML file with custom rules (may be repeated).",
    )
    parser.add_argument(
        "--disable",
        action="append",
        default=[],
        help="Disable a built-in rule kind (may be repeated).",
    )
    parser.add_argument(
        "--enable",
        action="append",
        default=[],
        help="Enable an off-by-default rule kind (may be repeated).",
    )
    parser.add_argument(
        "--mapping-file",
        type=str,
        default=None,
        help="Path to save mapping JSON file for hash/placeholder mode.",
    )
    parser.add_argument(
        "--allow-domain",
        action="append",
        default=[],
        help="Allowlist a domain from email anonymization (may be repeated).",
    )
    parser.add_argument(
        "--allow-ip",
        action="append",
        default=[],
        help="Allowlist an IP address from IP anonymization (may be repeated).",
    )
    parser.add_argument(
        "--json-key",
        action="append",
        default=[],
        help="Specify JSON key(s) or field paths to process in JSON log lines (may be repeated).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="parse_json",
        default=False,
        help="Parse input lines as JSON objects and anonymize string fields.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Do not write anonymized output; print per-kind match counts only.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Affects the dry-run summary format only (default: text).",
    )
    parser.add_argument(
        "--web-ui",
        "--serve",
        action="store_true",
        dest="web_ui",
        help="Launch the interactive local Web UI server.",
    )
    parser.add_argument(
        "--menu",
        "-m",
        action="store_true",
        dest="menu",
        help="Launch the interactive terminal console control menu.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host address for Web UI server (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port number for Web UI server (default: 8000).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"log-anonymizer {__version__} — Created by Abhirup Guha (https://insec.in)",
    )
    return parser


def _as_list(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list | tuple):
        return [str(item) for item in val]
    return []


def _load_config_dict(config_path_str: str | None) -> dict[str, Any]:
    if config_path_str is not None:
        p = Path(config_path_str)
        if not p.exists():
            raise ValueError(f"configuration file not found: {p}")
        try:
            content = p.read_text(encoding="utf-8")
            data = tomllib.loads(content)
        except Exception as err:
            raise ValueError(f"failed to load configuration file {p}: {err}") from err

        if p.name == "pyproject.toml":
            data = data.get("tool", {}).get("log-anonymizer", {})
        elif "tool" in data and "log-anonymizer" in data["tool"]:
            data = data["tool"]["log-anonymizer"]
        return data

    cwd = Path.cwd()
    anon_toml = cwd / ".log-anonymizer.toml"
    if anon_toml.is_file():
        try:
            content = anon_toml.read_text(encoding="utf-8")
            data = tomllib.loads(content)
            if "tool" in data and "log-anonymizer" in data["tool"]:
                data = data["tool"]["log-anonymizer"]
            return data
        except Exception as err:
            raise ValueError(f"failed to load configuration file {anon_toml}: {err}") from err

    pyproject_toml = cwd / "pyproject.toml"
    if pyproject_toml.is_file():
        try:
            content = pyproject_toml.read_text(encoding="utf-8")
            data = tomllib.loads(content)
            tool_section = data.get("tool", {}).get("log-anonymizer")
            if tool_section is not None:
                return tool_section
        except Exception as err:
            raise ValueError(f"failed to load configuration file {pyproject_toml}: {err}") from err

    return {}


def _get_config_option(config: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in config:
            return config[key]
    return None


def _apply_config_defaults(parser: argparse.ArgumentParser, config: dict[str, Any]) -> None:
    if not config:
        return

    defaults: dict[str, Any] = {}

    if (val := _get_config_option(config, "mode")) is not None:
        defaults["mode"] = str(val)
    if (val := _get_config_option(config, "rules")) is not None:
        defaults["rules"] = _as_list(val)
    if (val := _get_config_option(config, "disable")) is not None:
        defaults["disable"] = _as_list(val)
    if (val := _get_config_option(config, "enable")) is not None:
        defaults["enable"] = _as_list(val)
    if (
        val := _get_config_option(
            config, "allow-domain", "allow_domain", "allow-domains", "allow_domains"
        )
    ) is not None:
        defaults["allow_domain"] = _as_list(val)
    if (
        val := _get_config_option(config, "allow-ip", "allow_ip", "allow-ips", "allow_ips")
    ) is not None:
        defaults["allow_ip"] = _as_list(val)
    if (
        val := _get_config_option(config, "json-key", "json_key", "json-keys", "json_keys")
    ) is not None:
        defaults["json_key"] = _as_list(val)
    if (val := _get_config_option(config, "json", "parse_json", "parse-json")) is not None:
        defaults["parse_json"] = bool(val)
    if (val := _get_config_option(config, "in-place", "in_place")) is not None:
        defaults["in_place"] = bool(val)
    if (val := _get_config_option(config, "backup-ext", "backup_ext")) is not None:
        defaults["backup_ext"] = str(val)
    if (val := _get_config_option(config, "recursive")) is not None:
        defaults["recursive"] = bool(val)
    if (val := _get_config_option(config, "glob")) is not None:
        defaults["glob"] = str(val)
    if (val := _get_config_option(config, "jobs")) is not None:
        defaults["jobs"] = int(val)
    if (val := _get_config_option(config, "hash-key", "hash_key")) is not None:
        defaults["hash_key"] = str(val)
    if (val := _get_config_option(config, "hash-key-env", "hash_key_env")) is not None:
        defaults["hash_key_env"] = str(val)
    if (val := _get_config_option(config, "hash-length", "hash_length")) is not None:
        defaults["hash_length"] = int(val)
    if (val := _get_config_option(config, "mapping-file", "mapping_file")) is not None:
        defaults["mapping_file"] = str(val)
    if (val := _get_config_option(config, "dry-run", "dry_run")) is not None:
        defaults["dry_run"] = bool(val)
    if (val := _get_config_option(config, "format")) is not None:
        defaults["format"] = str(val)

    parser.set_defaults(**defaults)


def _process_in_place(
    file_path: Path,
    rules: list[Rule],
    mode: Mode,
    *,
    backup_ext: str | None = None,
    allow_domains: Iterable[str] | None = None,
    allow_ips: Iterable[str] | None = None,
    json_keys: Iterable[str] | None = None,
    parse_json: bool = False,
    dry_run: bool = False,
) -> dict[str, int]:
    if dry_run:
        with open(file_path, encoding="utf-8") as src:
            return anonymize_stream(
                src,
                None,
                rules,
                mode,
                allow_domains=allow_domains,
                allow_ips=allow_ips,
                json_keys=json_keys,
                parse_json=parse_json,
            )

    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=file_path.parent, delete=False
        ) as temp_file:
            temp_path = Path(temp_file.name)
            with open(file_path, encoding="utf-8") as src:
                counts = anonymize_stream(
                    src,
                    temp_file,
                    rules,
                    mode,
                    allow_domains=allow_domains,
                    allow_ips=allow_ips,
                    json_keys=json_keys,
                    parse_json=parse_json,
                )

        if backup_ext:
            ext = backup_ext if backup_ext.startswith(".") else f".{backup_ext}"
            backup_path = Path(f"{file_path}{ext}")
            shutil.copy2(file_path, backup_path)

        os.replace(temp_path, file_path)
        temp_path = None
        return counts
    finally:
        if temp_path is not None and temp_path.exists():
            with contextlib.suppress(OSError):
                temp_path.unlink()


def _process_file_worker(
    file_path: Path,
    mode_name: str,
    hash_key: bytes | None,
    hash_length: int,
    rule_files: list[Path],
    disable: list[str],
    enable: list[str],
    allow_domains: list[str] | None,
    allow_ips: list[str] | None,
    json_keys: list[str] | None,
    parse_json: bool,
    in_place: bool,
    backup_ext: str | None,
    dry_run: bool,
) -> tuple[Path, str | None, dict[str, int], dict[str, str], str | None]:
    try:
        rules = resolve_rules(rule_files=rule_files, disable=disable, enable=enable)
        mode = build_mode(mode_name, hash_key=hash_key, hash_length=hash_length)

        if in_place:
            counts = _process_in_place(
                file_path,
                rules,
                mode,
                backup_ext=backup_ext,
                allow_domains=allow_domains,
                allow_ips=allow_ips,
                json_keys=json_keys,
                parse_json=parse_json,
                dry_run=dry_run,
            )
            return file_path, None, counts, mode.get_mapping(), None
        else:
            if dry_run:
                with open(file_path, encoding="utf-8") as src:
                    counts = anonymize_stream(
                        src,
                        None,
                        rules,
                        mode,
                        allow_domains=allow_domains,
                        allow_ips=allow_ips,
                        json_keys=json_keys,
                        parse_json=parse_json,
                    )
                return file_path, None, counts, mode.get_mapping(), None
            else:
                buf = io.StringIO()
                with open(file_path, encoding="utf-8") as src:
                    counts = anonymize_stream(
                        src,
                        buf,
                        rules,
                        mode,
                        allow_domains=allow_domains,
                        allow_ips=allow_ips,
                        json_keys=json_keys,
                        parse_json=parse_json,
                    )
                return file_path, buf.getvalue(), counts, mode.get_mapping(), None
    except Exception as exc:
        return file_path, None, {}, {}, str(exc)


def _process_file_thread_worker(
    file_path: Path,
    rules: list[Rule],
    mode: Mode,
    allow_domains: list[str] | None,
    allow_ips: list[str] | None,
    json_keys: list[str] | None,
    parse_json: bool,
    in_place: bool,
    backup_ext: str | None,
    dry_run: bool,
) -> tuple[Path, str | None, dict[str, int], dict[str, str], str | None]:
    try:
        if in_place:
            counts = _process_in_place(
                file_path,
                rules,
                mode,
                backup_ext=backup_ext,
                allow_domains=allow_domains,
                allow_ips=allow_ips,
                json_keys=json_keys,
                parse_json=parse_json,
                dry_run=dry_run,
            )
            return file_path, None, counts, mode.get_mapping(), None
        else:
            if dry_run:
                with open(file_path, encoding="utf-8") as src:
                    counts = anonymize_stream(
                        src,
                        None,
                        rules,
                        mode,
                        allow_domains=allow_domains,
                        allow_ips=allow_ips,
                        json_keys=json_keys,
                        parse_json=parse_json,
                    )
                return file_path, None, counts, mode.get_mapping(), None
            else:
                buf = io.StringIO()
                with open(file_path, encoding="utf-8") as src:
                    counts = anonymize_stream(
                        src,
                        buf,
                        rules,
                        mode,
                        allow_domains=allow_domains,
                        allow_ips=allow_ips,
                        json_keys=json_keys,
                        parse_json=parse_json,
                    )
                return file_path, buf.getvalue(), counts, mode.get_mapping(), None
    except Exception as exc:
        return file_path, None, {}, {}, str(exc)


def _run_parallel_jobs(
    input_paths: list[Path],
    jobs: int,
    rules: list[Rule],
    mode: Mode,
    mode_name: str,
    hash_key: bytes | None,
    hash_length: int,
    rule_files: list[Path],
    disable: list[str],
    enable: list[str],
    allow_domains: list[str] | None,
    allow_ips: list[str] | None,
    json_keys: list[str] | None,
    parse_json: bool,
    in_place: bool,
    backup_ext: str | None,
    dry_run: bool,
) -> list[tuple[Path, str | None, dict[str, int], dict[str, str], str | None]]:
    if mode_name == "placeholder":
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
            futures = [
                executor.submit(
                    _process_file_thread_worker,
                    f_path,
                    rules,
                    mode,
                    allow_domains,
                    allow_ips,
                    json_keys,
                    parse_json,
                    in_place,
                    backup_ext,
                    dry_run,
                )
                for f_path in input_paths
            ]
            return [future.result() for future in futures]

    try:
        with concurrent.futures.ProcessPoolExecutor(max_workers=jobs) as executor:
            futures = [
                executor.submit(
                    _process_file_worker,
                    f_path,
                    mode_name,
                    hash_key,
                    hash_length,
                    rule_files,
                    disable,
                    enable,
                    allow_domains,
                    allow_ips,
                    json_keys,
                    parse_json,
                    in_place,
                    backup_ext,
                    dry_run,
                )
                for f_path in input_paths
            ]
            return [future.result() for future in futures]
    except (RuntimeError, OSError, AttributeError):
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
            futures = [
                executor.submit(
                    _process_file_thread_worker,
                    f_path,
                    rules,
                    mode,
                    allow_domains,
                    allow_ips,
                    json_keys,
                    parse_json,
                    in_place,
                    backup_ext,
                    dry_run,
                )
                for f_path in input_paths
            ]
            return [future.result() for future in futures]


def main(argv: list[str] | None = None) -> int:
    pre_parser = argparse.ArgumentParser(add_help=False)
    pre_parser.add_argument("--config", type=str, default=None)
    pre_args, _ = pre_parser.parse_known_args(argv)

    try:
        config_dict = _load_config_dict(pre_args.config)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    parser = build_parser()
    _apply_config_defaults(parser, config_dict)
    args = parser.parse_args(argv)

    if args.menu:
        from log_anonymizer.launcher import main as launcher_main

        return launcher_main()

    if args.web_ui:
        from log_anonymizer.web import run_web_ui

        run_web_ui(host=args.host, port=args.port)
        return 0

    if args.jobs < 1:
        print("error: --jobs must be at least 1", file=sys.stderr)
        return 2

    if args.in_place and args.output is not None:
        print("error: --in-place and --output cannot be used together", file=sys.stderr)
        return 2

    if args.backup_ext is not None and not args.in_place:
        print("error: --backup-ext requires --in-place", file=sys.stderr)
        return 2

    if args.in_place and not args.input:
        print(
            "error: --in-place requires input files (cannot read from stdin)",
            file=sys.stderr,
        )
        return 2

    # Resolve input paths & directory recursion
    input_paths: list[Path] = []
    if args.input:
        for raw_path in args.input:
            p = Path(raw_path)
            if p.is_dir():
                if not args.recursive:
                    print(
                        f"error: {p} is a directory (use -r/--recursive to process directories)",
                        file=sys.stderr,
                    )
                    return 2
                matching = sorted([f for f in p.rglob(args.glob) if f.is_file()])
                input_paths.extend(matching)
            else:
                input_paths.append(p)

    output_path = Path(args.output) if args.output is not None else None

    if output_path is not None and not args.in_place:
        same_paths = [
            input_path
            for input_path in input_paths
            if input_path.exists() and input_path.resolve() == output_path.resolve()
        ]
        if same_paths:
            print(
                f"error: refusing to use the same file for --input and --output: {same_paths[0]}",
                file=sys.stderr,
            )
            return 2

    rule_files = [Path(path) for path in args.rules]
    try:
        rules = resolve_rules(
            rule_files=rule_files,
            disable=args.disable,
            enable=args.enable,
        )
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    try:
        hash_key = _resolve_hash_key(args)
        mode = build_mode(args.mode, hash_key=hash_key, hash_length=args.hash_length)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    total_counts: dict[str, int] = {}

    # Parallel processing when jobs > 1 and multiple input files
    if args.jobs > 1 and len(input_paths) > 1:
        results = _run_parallel_jobs(
            input_paths=input_paths,
            jobs=args.jobs,
            rules=rules,
            mode=mode,
            mode_name=args.mode,
            hash_key=hash_key,
            hash_length=args.hash_length,
            rule_files=rule_files,
            disable=args.disable,
            enable=args.enable,
            allow_domains=args.allow_domain or None,
            allow_ips=args.allow_ip or None,
            json_keys=args.json_key or None,
            parse_json=args.parse_json,
            in_place=args.in_place,
            backup_ext=args.backup_ext,
            dry_run=args.dry_run,
        )

        with contextlib.ExitStack() as stack:
            if not args.dry_run and not args.in_place:
                if output_path is None:
                    dest: TextIO | None = sys.stdout
                else:
                    dest = stack.enter_context(open(output_path, "w", encoding="utf-8"))
            else:
                dest = None

            needs_boundary = False
            for f_path, text_out, f_counts, f_mapping, err in results:
                if err is not None:
                    print(f"error: failed to process {f_path}: {err}", file=sys.stderr)
                    return 2

                for k, v in f_counts.items():
                    total_counts[k] = total_counts.get(k, 0) + v

                if hasattr(mode, "_mapping") and isinstance(mode._mapping, dict):
                    mode._mapping.update(f_mapping)

                if dest is not None and text_out is not None:
                    if needs_boundary:
                        dest.write("\n")
                        needs_boundary = False
                    dest.write(text_out)
                    needs_boundary = not text_out.endswith("\n")

    # Sequential processing (jobs == 1, or single file, or stdin)
    elif args.in_place:
        for f_path in input_paths:
            try:
                counts = _process_in_place(
                    f_path,
                    rules,
                    mode,
                    backup_ext=args.backup_ext,
                    allow_domains=args.allow_domain or None,
                    allow_ips=args.allow_ip or None,
                    json_keys=args.json_key or None,
                    parse_json=args.parse_json,
                    dry_run=args.dry_run,
                )
                for k, v in counts.items():
                    total_counts[k] = total_counts.get(k, 0) + v
            except OSError as error:
                print(f"error: {error}", file=sys.stderr)
                return 2
    else:
        with contextlib.ExitStack() as stack:
            sources: list[TextIO]
            if input_paths:
                sources = [
                    stack.enter_context(open(path, encoding="utf-8")) for path in input_paths
                ]
            else:
                sources = [sys.stdin]

            if args.dry_run:
                dest = None
            elif output_path is None:
                dest = sys.stdout
            else:
                dest = stack.enter_context(open(output_path, "w", encoding="utf-8"))

            total_counts = anonymize_stream(
                _iter_sources_with_boundaries(sources),
                dest,
                rules,
                mode,
                allow_domains=args.allow_domain or None,
                allow_ips=args.allow_ip or None,
                json_keys=args.json_key or None,
                parse_json=args.parse_json,
            )

    if args.mapping_file:
        mode.save_mapping(args.mapping_file)

    if args.dry_run:
        _print_dry_run_summary(total_counts, args.format)

    return 0


def _resolve_hash_key(args: argparse.Namespace) -> bytes | None:
    hash_options_used = args.hash_key is not None or args.hash_key_env is not None
    hash_options_used = hash_options_used or args.hash_length != 8
    if args.mode != "hash" and hash_options_used:
        raise ValueError("--hash-* options require --mode hash")

    if args.hash_key is not None and args.hash_key_env is not None:
        raise ValueError("--hash-key and --hash-key-env cannot be used together")

    if args.hash_key_env is not None:
        value = os.environ.get(args.hash_key_env)
        if value is None:
            raise ValueError(f"environment variable {args.hash_key_env!r} is not set")
        if value == "":
            raise ValueError(f"environment variable {args.hash_key_env!r} is empty")
        return value.encode("utf-8")

    if args.hash_key is not None:
        if args.hash_key == "":
            raise ValueError("--hash-key cannot be empty")
        return args.hash_key.encode("utf-8")

    return None


def _iter_sources_with_boundaries(sources: Iterable[TextIO]) -> Iterator[str]:
    """Yield all source lines, adding a newline between adjacent file contents."""

    needs_boundary = False
    for source in sources:
        for line in source:
            if needs_boundary:
                yield "\n"
                needs_boundary = False
            yield line
            needs_boundary = not line.endswith("\n")


def _print_dry_run_summary(counts: dict[str, int], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps({"counts": counts, "total": sum(counts.values())}, indent=2))
        return

    if not counts:
        print("(no matches)")
        return

    width = max(len(kind) for kind in counts)
    for kind in sorted(counts, key=lambda k: (-counts[k], k)):
        print(f"{kind.ljust(width)}  {counts[kind]}")
    print(f"{'total'.ljust(width)}  {sum(counts.values())}")


if __name__ == "__main__":
    sys.exit(main())
