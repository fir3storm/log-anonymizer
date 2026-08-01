# SPDX-License-Identifier: Apache-2.0
"""Interactive terminal menu launcher for log-anonymizer."""

from __future__ import annotations

import json
import os
import sys
import webbrowser
from pathlib import Path

from log_anonymizer.anonymizer import Anonymizer, anonymize_stream
from log_anonymizer.modes import build_mode
from log_anonymizer.rules import builtin_rules, resolve_rules
from log_anonymizer.web import run_web_ui


def print_banner() -> None:
    print("\n" + "=" * 62)
    print("🔒  LOG ANONYMIZER - INTERACTIVE CONTROL MENU  🔒".center(62))
    print("=" * 62)


def print_menu() -> None:
    print("\nSelect an action:")
    print("  [1] 🌐 Launch Web Control Center (Opens in Browser)")
    print("  [2] 📝 Anonymize Raw Log Text (Terminal Playground)")
    print("  [3] 📁 Anonymize a Log File")
    print("  [4] 📂 Batch Anonymize a Directory (Multi-Core / Parallel)")
    print("  [5] 🛡️  View Built-in Detectors & Rules")
    print("  [6] 🔑 Search & Revert Mapping File (map.json)")
    print("  [7] ⚙️  View Active Configuration")
    print("  [8] ❌ Exit")
    print("-" * 62)


def prompt(text: str, default: str = "") -> str:
    default_str = f" [{default}]" if default else ""
    try:
        val = input(f"{text}{default_str}: ").strip()
        return val if val else default
    except (EOFError, KeyboardInterrupt):
        print("\nExiting...")
        sys.exit(0)


def prompt_mode() -> tuple[str, bytes | None, int]:
    print("\nSelect Anonymization Mode:")
    print("  1. redact     -> Replace with [REDACTED:KIND] (Default)")
    print("  2. hash       -> Replace with [KIND:hash_digest]")
    print("  3. placeholder -> Replace with <<<KIND_1>>> (Referential Integrity)")
    choice = prompt("Choice (1-3)", "1")

    mode_map = {"1": "redact", "2": "hash", "3": "placeholder"}
    mode = mode_map.get(choice, "redact")

    hash_key: bytes | None = None
    hash_length = 8

    if mode == "hash":
        key_str = prompt("HMAC Secret Key (press Enter for un-salted SHA256)")
        if key_str:
            hash_key = key_str.encode("utf-8")
        len_str = prompt("Hash Digest Length (8-64)", "8")
        try:
            hash_length = int(len_str)
        except ValueError:
            hash_length = 8

    return mode, hash_key, hash_length


def action_launch_web_ui() -> None:
    print("\n--- 🌐 LAUNCH WEB CONTROL CENTER ---")
    host = prompt("Host address", "127.0.0.1")
    port_str = prompt("Port number", "8000")
    try:
        port = int(port_str)
    except ValueError:
        port = 8000

    url = f"http://{host}:{port}/"
    print(f"\nOpening {url} in your default web browser...")
    try:
        webbrowser.open(url)
    except Exception as e:
        print(f"Notice: Could not open browser automatically ({e}). Please visit {url} manually.")

    run_web_ui(host=host, port=port)


def action_anonymize_text() -> None:
    print("\n--- 📝 ANONYMIZE RAW LOG TEXT ---")
    print("Enter or paste your raw log text below (type 'END' on a new line when done):")
    lines: list[str] = []
    while True:
        try:
            line = input()
            if line.strip() == "END":
                break
            lines.append(line)
        except (EOFError, KeyboardInterrupt):
            break

    if not lines:
        print("No text entered.")
        return

    raw_text = "\n".join(lines) + "\n"
    mode_str, hash_key, hash_length = prompt_mode()
    domains_str = prompt("Allowed domains (comma separated, e.g. company.com)")
    allow_domains = [d.strip() for d in domains_str.split(",") if d.strip()] if domains_str else None

    ips_str = prompt("Allowed IPs (comma separated, e.g. 127.0.0.1)")
    allow_ips = [i.strip() for i in ips_str.split(",") if i.strip()] if ips_str else None

    anon = Anonymizer(
        mode=mode_str,
        hash_key=hash_key,
        hash_length=hash_length,
        allow_domains=allow_domains,
        allow_ips=allow_ips,
    )

    clean_text = anon.anonymize_text(raw_text)

    print("\n" + "=" * 30 + " RESULT " + "=" * 30)
    print(clean_text)
    print("=" * 68)

    mapping = anon.get_mapping()
    if mapping:
        save_map = prompt("Export mapping file? (y/n)", "n").lower()
        if save_map == "y":
            map_path = prompt("Mapping file path", "map.json")
            anon.save_mapping(map_path)
            print(f"Saved mapping file to {map_path}")


def action_anonymize_file() -> None:
    print("\n--- 📁 ANONYMIZE LOG FILE ---")
    in_path_str = prompt("Input file path")
    if not in_path_str:
        print("Error: Input path is required.")
        return

    in_path = Path(in_path_str)
    if not in_path.is_file():
        print(f"Error: File '{in_path}' does not exist.")
        return

    in_place_choice = prompt("Process file in-place? (y/n)", "n").lower()
    in_place = in_place_choice == "y"

    out_path: Path | None = None
    backup_ext: str | None = None

    if in_place:
        backup_choice = prompt("Create backup file? (e.g. .bak, or press Enter for no backup)")
        if backup_choice:
            backup_ext = backup_choice if backup_choice.startswith(".") else f".{backup_choice}"
    else:
        out_path_str = prompt("Output file path (press Enter for stdout)")
        if out_path_str:
            out_path = Path(out_path_str)

    mode_str, hash_key, hash_length = prompt_mode()
    mapping_file = prompt("Export mapping file path (optional, e.g. map.json)")

    # Build command arguments
    argv = ["--input", str(in_path), "--mode", mode_str]
    if in_place:
        argv.append("--in-place")
        if backup_ext:
            argv.extend(["--backup-ext", backup_ext])
    elif out_path:
        argv.extend(["--output", str(out_path)])

    if hash_key:
        argv.extend(["--hash-key", hash_key.decode("utf-8")])
    if hash_length != 8:
        argv.extend(["--hash-length", str(hash_length)])
    if mapping_file:
        argv.extend(["--mapping-file", mapping_file])

    from log_anonymizer.cli import main as cli_main

    print("\nExecuting anonymization...")
    ret = cli_main(argv)
    if ret == 0:
        print("✅ Anonymization completed successfully.")
    else:
        print(f"❌ Anonymization failed with exit code {ret}.")


def action_anonymize_directory() -> None:
    print("\n--- 📂 BATCH ANONYMIZE DIRECTORY ---")
    dir_str = prompt("Directory path")
    if not dir_str:
        print("Error: Directory path is required.")
        return

    dir_path = Path(dir_str)
    if not dir_path.is_dir():
        print(f"Error: Directory '{dir_path}' does not exist.")
        return

    glob_pattern = prompt("Glob pattern filter", "*.log")
    jobs_str = prompt("Parallel jobs count", "4")
    in_place_choice = prompt("Process files in-place? (y/n)", "y").lower()
    in_place = in_place_choice == "y"

    mode_str, hash_key, hash_length = prompt_mode()

    argv = [
        "--input",
        str(dir_path),
        "--recursive",
        "--glob",
        glob_pattern,
        "--jobs",
        jobs_str,
        "--mode",
        mode_str,
    ]

    if in_place:
        argv.append("--in-place")
    else:
        out_dir = prompt("Output directory path")
        if out_dir:
            argv.extend(["--output", out_dir])

    if hash_key:
        argv.extend(["--hash-key", hash_key.decode("utf-8")])

    from log_anonymizer.cli import main as cli_main

    print("\nRunning batch directory anonymization...")
    ret = cli_main(argv)
    if ret == 0:
        print("✅ Batch processing completed successfully.")
    else:
        print(f"❌ Batch processing failed with exit code {ret}.")


def action_view_detectors() -> None:
    print("\n--- 🛡️ BUILT-IN DETECTORS & RULES ---")
    rules = builtin_rules()
    print(f"{'KIND':<24} {'DEFAULT':<10} {'NAME'}")
    print("-" * 60)
    for r in rules:
        status = "✅ ON" if r.enabled_by_default else "❌ OFF"
        print(f"{r.kind:<24} {status:<10} {r.name}")
    print("-" * 60)
    print(f"Total built-in detectors: {len(rules)}")


def action_search_mapping() -> None:
    print("\n--- 🔑 SEARCH & REVERT MAPPING FILE ---")
    map_str = prompt("Path to mapping file (map.json)")
    if not map_str:
        return
    map_path = Path(map_str)
    if not map_path.is_file():
        print(f"Error: Mapping file '{map_path}' not found.")
        return

    try:
        data = json.loads(map_path.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"Error reading mapping file: {e}")
        return

    print(f"Loaded {len(data)} mapping entries.")
    query = prompt("Search query or token to revert (press Enter to list all)")

    matched = 0
    print("\n" + f"{'TOKEN':<30} -> {'ORIGINAL VALUE'}")
    print("-" * 65)
    for token, original in data.items():
        if not query or query.lower() in token.lower() or query.lower() in original.lower():
            print(f"{token:<30} -> {original}")
            matched += 1
            if matched >= 50:
                print("... (showing first 50 matches)")
                break
    print("-" * 65)


def action_view_config() -> None:
    print("\n--- ⚙️ ACTIVE CONFIGURATION ---")
    config_paths = [Path(".log-anonymizer.toml"), Path("pyproject.toml")]
    found = False
    for p in config_paths:
        if p.is_file():
            print(f"\nConfiguration file found: {p.resolve()}")
            print("-" * 50)
            print(p.read_text(encoding="utf-8"))
            found = True
            break

    if not found:
        print("No configuration file (.log-anonymizer.toml or pyproject.toml) found in current working directory.")
        print("Default settings are in effect.")


def main() -> int:
    print_banner()
    while True:
        print_menu()
        choice = prompt("Enter choice (1-8)", "1")
        if choice == "1":
            action_launch_web_ui()
        elif choice == "2":
            action_anonymize_text()
        elif choice == "3":
            action_anonymize_file()
        elif choice == "4":
            action_anonymize_directory()
        elif choice == "5":
            action_view_detectors()
        elif choice == "6":
            action_search_mapping()
        elif choice == "7":
            action_view_config()
        elif choice == "8":
            print("\nGoodbye! 🔒")
            break
        else:
            print("Invalid choice. Please enter a number between 1 and 8.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
