# log-anonymizer

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Python: 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![CI](https://github.com/fir3storm/log-anonymizer/actions/workflows/ci.yml/badge.svg)](https://github.com/fir3storm/log-anonymizer/actions/workflows/ci.yml)

Redact PII and secrets from log files locally with regex-based detectors. Pure
Python stdlib — nothing leaves your machine.

## What it does

`log-anonymizer` reads lines from stdin or files, runs them past a set of
built-in detectors (emails, IPs, credit cards with Luhn verification, SSNs,
AWS/GitHub/JWT/Bearer tokens, phones), and replaces matches in one of three
modes:

| Mode | Replacement | Use case |
| --- | --- | --- |
| `redact` (default) | `[REDACTED:KIND]` | Share logs safely with no recovery path. |
| `hash` | `[KIND:<first-8-sha256>]` | Preserve equality (same token everywhere) while hiding the value. |
| `placeholder` | `<<<KIND_N>>>` | Preserve referential integrity (e.g., same IP → same `<<<IPV4_1>>>`) for human debugging. |

## Install

```bash
pip install .
```

Editable, for development:

```bash
pip install -e ".[dev]"
```

## Usage

Redact a log file in place:

```bash
$ log-anonymizer --input app.log --output app.clean.log
```

Pipe through stdin/stdout:

```bash
$ cat app.log | log-anonymizer > app.clean.log
```

Show what would be redacted (no output, just per-kind counts):

```bash
$ log-anonymizer --input app.log --dry-run
email  42
ipv4   17
jwt    3
total  62
```

Use placeholder mode for human-reviewable anonymization:

```bash
$ printf '[2026-04-22] alice@example.com from 10.0.0.5\n[2026-04-22] alice@example.com from 10.0.0.5\n' | log-anonymizer --mode placeholder
[2026-04-22] <<<EMAIL_1>>> from <<<IPV4_1>>>
[2026-04-22] <<<EMAIL_1>>> from <<<IPV4_1>>>
```

Apply custom rules from a TOML file:

```toml
# rules.toml
[[rules]]
name = "internal-employee-id"
pattern = '\bEMP-\d{6}\b'
kind = "employee_id"
```

```bash
$ log-anonymizer --rules rules.toml --input app.log
```

## Built-in detectors

| Kind | On by default | Notes |
| --- | --- | --- |
| `credit_card` | ✅ | 13–19 digits, Luhn-validated to reduce false positives. |
| `bearer` | ✅ | `Authorization: Bearer <token>` header lines. |
| `basic_auth` | ✅ | `Authorization: Basic <b64>` header lines. |
| `aws_access_key_id` | ✅ | `AKIA`/`ASIA`/`AROA`/`AIPA`/`ANPA`/`ANVA`/`AGPA` + 16 upper-alphanumeric. |
| `github_token` | ✅ | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + ≥ 36 alphanumeric. |
| `aws_secret_key` | ❌ | 40-char base64-ish; disabled by default (high false-positive rate). Enable with `--enable aws_secret_key`. |
| `jwt` | ✅ | Three base64url segments separated by `.`. |
| `ssn` | ✅ | US format `AAA-BB-CCCC` with reserved-range exclusions. |
| `email` | ✅ | Practical RFC 5322 subset. |
| `ipv6` | ✅ | Canonical and `::`-compressed forms. |
| `ipv4` | ✅ | Octet-range-checked (`0`–`255`). |
| `phone` | ✅ | E.164-style + common separator formats. |

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--input PATH` | stdin | Input file (repeatable for multiple files). |
| `--output PATH` | stdout | Output file. |
| `--mode {redact,hash,placeholder}` | `redact` | Replacement strategy. |
| `--rules PATH` | — | Custom rules TOML file (repeatable). |
| `--disable KIND` | — | Turn off a built-in rule (repeatable). |
| `--enable KIND` | — | Turn on an off-by-default rule (repeatable). |
| `--dry-run` | off | Report per-kind counts; write nothing. |
| `--format {text,json}` | `text` | Affects dry-run summary only. |
| `--version` | — | Print version and exit. |

## Limitations

- This is a **best-effort** regex tool, not a DLP product. Review output before
  sharing. False positives are possible (especially for `aws_secret_key`, which
  is off by default); false negatives are also possible (e.g., unusual IPv6
  abbreviations or obfuscated tokens).
- Line-oriented: secrets spanning a line break will not be detected.
- Regex-based: non-English email/phone/SSN formats may not match.

## Responsible use

Intended for anonymizing logs you own or have authority to process. Do not use
this tool to "anonymize" logs in a way that satisfies a legal privacy
obligation without reviewing the output — no regex tool is a substitute for a
purpose-built data-loss-prevention system.

## License

Apache-2.0 — see [LICENSE](LICENSE).

---

Powered by **Abhirup Guha**.
