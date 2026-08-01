# log-anonymizer

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Python: 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![CI](https://github.com/fir3storm/log-anonymizer/actions/workflows/ci.yml/badge.svg)](https://github.com/fir3storm/log-anonymizer/actions/workflows/ci.yml)

Redact PII and secrets from log files locally with regex-based detectors, an interactive terminal menu launcher, and a Web Control Center. Pure Python stdlib — nothing leaves your machine.

**Created by Abhirup Guha ([insec.in](https://insec.in))**

---

## What it does

`log-anonymizer` reads lines from stdin or files, runs them past a set of built-in detectors (emails, IPs, credit cards with Luhn verification, SSNs, GCP/AWS/GitHub/OpenAI/Slack/Stripe/Azure tokens, database URLs, UUIDs, MAC addresses, IBANs, CIDR subnets, phones, key-value secrets), and replaces matches in one of three modes:

| Mode | Replacement | Use case |
| --- | --- | --- |
| `redact` (default) | `[REDACTED:KIND]` | Share logs safely with no recovery path. |
| `hash` | `[KIND:<hash>]` | Preserve equality (same token everywhere) while hiding the value. Use an HMAC key for safer hashes. |
| `placeholder` | `<<<KIND_N>>>` | Preserve referential integrity (e.g., same IP → same `<<<IPV4_1>>>`) for human debugging. |

---

## 💻 Interactive Terminal Menu Launcher

`log-anonymizer` includes a full-featured, prompt-driven console control menu launcher ([`src/log_anonymizer/launcher.py`](file:///D:/My%20Softwares/No%20name/log-anonymizer/src/log_anonymizer/launcher.py)) so you can operate every capability of the tool without remembering complex CLI flags.

Launch the menu using either command:

```bash
log-anonymizer --menu
# Or via dedicated script entry point:
log-anonymizer-menu
```

### Menu Options Breakdown

```text
==============================================================
🔒  LOG ANONYMIZER - INTERACTIVE CONTROL MENU  🔒
==============================================================

Select an action:
  [1] 🌐 Launch Web Control Center (Opens in Browser)
  [2] 📝 Anonymize Raw Log Text (Terminal Playground)
  [3] 📁 Anonymize a Log File
  [4] 📂 Batch Anonymize a Directory (Multi-Core / Parallel)
  [5] 🛡️  View Built-in Detectors & Rules
  [6] 🔑 Search & Revert Mapping File (map.json)
  [7] ⚙️  View Active Configuration
  [8] ❌ Exit
--------------------------------------------------------------
```

| Option | Name | Description & Workflow |
| --- | --- | --- |
| **`[1]`** | **Launch Web Control Center** | Binds local server, opens `http://127.0.0.1:8000/` automatically in default browser. |
| **`[2]`** | **Anonymize Raw Log Text** | Terminal text playground. Paste multi-line raw log snippets, choose mode (`redact`/`hash`/`placeholder`), specify allowlist domains/IPs, and preview clean output instantly. |
| **`[3]`** | **Anonymize a Log File** | Single-file processing wizard. Prompts for input/output paths or `--in-place` with backup file options, mode selection, and mapping export. |
| **`[4]`** | **Batch Anonymize Directory** | Multi-file directory batch processor. Prompts for target directory, glob pattern (`*.log`), parallel worker jobs (`-j 4`), in-place updating, and executes multi-core processing. |
| **`[5]`** | **View Built-in Detectors** | Displays interactive table of all 25 built-in detectors with default status (ON/OFF) and regex description. |
| **`[6]`** | **Search & Revert Mapping** | Loads `map.json` mapping files generated in `placeholder` or `hash` mode. Search tokens (`<<<EMAIL_1>>>`) to look up original values or de-anonymize strings. |
| **`[7]`** | **View Active Config** | Inspects loaded settings from `.log-anonymizer.toml` or `pyproject.toml` in current directory. |
| **`[8]`** | **Exit** | Cleanly exits the launcher console loop. |

---

## 🌐 Interactive Web Control Center

Launch an interactive local Web UI with side-by-side log comparison, real-time metrics, detector toggles, sample logs loader, custom rules tester, mapping viewer, and file upload/download:

```bash
log-anonymizer --web-ui
# Or launch directly with custom port:
log-anonymizer-ui --port 8080
```

---

## Install

```bash
pip install .
```

Editable, for development:

```bash
pip install -e ".[dev]"
```

---

## Usage

Redact a log file to a new file:

```bash
$ log-anonymizer --input app.log --output app.clean.log
```

In-place safe editing with automatic backup:

```bash
$ log-anonymizer --input app.log --in-place --backup-ext .bak
```

Recursive directory anonymization with parallel worker processing:

```bash
$ log-anonymizer --input /var/log/app/ --recursive --glob "*.log" --jobs 4 --in-place
```

Structured JSON log key redaction:

```bash
$ log-anonymizer --input events.json --json-key user.email --json-key headers.authorization
```

Export reversible mapping dictionary (placeholder/hash modes):

```bash
$ log-anonymizer --input app.log --mode placeholder --mapping-file map.json
```

Domain and IP Allowlisting:

```bash
$ log-anonymizer --input app.log --allow-domain company.com --allow-ip 127.0.0.1
```

Pipe through stdin/stdout:

```bash
$ cat app.log | log-anonymizer > app.clean.log
```

---

## Python Library Usage

`log-anonymizer` can also be used as a Python library:

```python
from log_anonymizer import Anonymizer

anon = Anonymizer(
    mode="placeholder",
    allow_domains=["example.com"],
    allow_ips=["127.0.0.1"],
)

clean_text = anon.anonymize_text("Login from user@example.com (127.0.0.1) and attacker@evil.com (192.168.1.5)")
mapping = anon.get_mapping()
```

---

## Built-in detectors

| Kind | On by default | Notes |
| --- | --- | --- |
| `credit_card` | ✅ | 13–19 digits, Luhn-validated to reduce false positives. |
| `bearer` | ✅ | Token value from `Authorization: Bearer <token>` headers. |
| `basic_auth` | ✅ | Base64 value from `Authorization: Basic <b64>` headers. |
| `database_url` | ✅ | Credential-bearing PostgreSQL/MySQL/MongoDB/Redis URLs. |
| `private_key` | ✅ | Single-line private key blocks, including escaped-newline log values. |
| `aws_access_key_id` | ✅ | `AKIA`/`ASIA`/`AROA`/`AIPA`/`ANPA`/`ANVA`/`AGPA` + 16 upper-alphanumeric. |
| `gcp_api_key` | ✅ | Google Cloud `AIzaSy` API keys. |
| `azure_connection_string` | ✅ | Azure Storage / Service connection strings. |
| `azure_sas_token` | ✅ | Azure Shared Access Signature query parameters. |
| `github_token` | ✅ | Classic `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` and `github_pat_` fine-grained tokens. |
| `openai_api_key` | ✅ | Common `sk-`, `sk-proj-`, and `sk-svcacct-` key shapes. |
| `slack_token` | ✅ | Common `xox*` and `xoxe-*` token shapes. |
| `stripe_key` | ✅ | `sk_live_`/`sk_test_` and restricted-key variants. |
| `mac_address` | ✅ | Standard 6-octet MAC addresses (`00:1B:44:11:3A:B7`). |
| `uuid` | ✅ | Standard 8-4-4-4-12 hex UUIDs. |
| `iban` | ✅ | International Bank Account Numbers. |
| `cidr` | ✅ | IPv4 subnets (`10.0.0.0/8`, `192.168.1.0/24`). |
| `aws_secret_key` | ❌ | 40-char base64-ish; disabled by default (high false-positive rate). |
| `kv_secret` | ❌ | Common key-value secrets (`password=...`, `api_key=...`); disabled by default. |
| `jwt` | ✅ | Three base64url segments separated by `.`. |
| `ssn` | ✅ | US format `AAA-BB-CCCC` with reserved-range exclusions. |
| `email` | ✅ | Practical RFC 5322 subset. |
| `ipv6` | ✅ | Canonical and `::`-compressed forms. |
| `ipv4` | ✅ | Octet-range-checked (`0`–`255`). |
| `phone` | ✅ | E.164-style + common separator formats. |

---

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--input PATH` | stdin | Input file or directory (repeatable). |
| `--output PATH` | stdout | Output file path. |
| `--in-place`, `-i` | off | Modify input files in place atomically. |
| `--backup-ext EXT` | — | Extension for backup files when using `--in-place` (e.g. `.bak`). |
| `--recursive`, `-r` | off | Recursively scan directories passed to `--input`. |
| `--glob GLOB` | `*.log` | Glob pattern for recursive directory scanning. |
| `--jobs N`, `-j N` | `1` | Number of parallel worker jobs for multi-file processing. |
| `--mode {redact,hash,placeholder}` | `redact` | Replacement strategy. |
| `--allow-domain DOMAIN` | — | Domain to exclude from email redaction (repeatable). |
| `--allow-ip IP` | — | IP address to exclude from IP anonymization (repeatable). |
| `--json-key KEY` | — | Specific JSON field key path to anonymize (repeatable). |
| `--mapping-file PATH` | — | Path to export token mapping dictionary (placeholder/hash modes). |
| `--config PATH` | auto | Load configuration TOML file (`.log-anonymizer.toml` / `pyproject.toml`). |
| `--menu`, `-m` | off | Launch the interactive terminal console control menu. |
| `--web-ui`, `--serve` | off | Launch the interactive Web Control Center. |
| `--port PORT` | `8000` | Port for the Web Control Center. |
| `--dry-run` | off | Report per-kind counts; write nothing. |
| `--format {text,json}` | `text` | Affects dry-run summary format. |
| `--version` | — | Print version and exit. |

---

## 📋 Changelog

### v0.2.0 (Major Release)
* **🌐 Web Control Center**:
  - Embedded zero-dependency HTTP server (`web.py`) with dark theme dashboard, live playground, batch file/directory processing, custom rules tester, mapping viewer/reverter, and REST API endpoints (`/api/anonymize`, `/api/detectors`, `/api/batch`, `/api/config`, `/api/rules/custom`, `/api/mapping`).
  - Added CLI launcher commands `log-anonymizer --web-ui` and `log-anonymizer-ui`.
* **💻 Interactive Console Launcher**:
  - Interactive terminal menu application (`log-anonymizer --menu` / `log-anonymizer-menu`).
* **🛡️ 8 New Built-in Detectors**:
  - GCP API Keys (`AIzaSy...`).
  - Azure Connection Strings & Shared Access Signature (SAS) tokens.
  - MAC Addresses (`00:1B:44:11:3A:B7`).
  - Standard UUIDs / GUIDs.
  - International Bank Account Numbers (IBAN).
  - IPv4 CIDR Subnets (`10.0.0.0/8`).
  - Key-Value Secret Pairs (`password=...`).
* **⚡ Atomic In-Place Editing & Parallel Multi-Core Jobs**:
  - Added `--in-place` (`-i`) flag with optional `--backup-ext .bak`.
  - Added `--jobs N` (`-j N`) flag for multi-processing directory scans.
  - Added `--recursive` (`-r`) and `--glob GLOB` flags.
* **🎯 Allowlists & JSON Log Mode**:
  - Added domain allowlists (`--allow-domain`) and IP allowlists (`--allow-ip`).
  - Added structured JSON key path redactions (`--json-key`).
* **🔑 Reversible Mapping Export**:
  - Added `--mapping-file map.json` to export token mappings in `placeholder` and `hash` modes.
* **🐍 High-Level Python Library API**:
  - Exported `Anonymizer` class in `log_anonymizer`.

---

## License

Apache-2.0 — see [LICENSE](LICENSE).

---

Created by **Abhirup Guha** ([insec.in](https://insec.in)).
