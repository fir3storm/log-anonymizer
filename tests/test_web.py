# SPDX-License-Identifier: Apache-2.0
"""Tests for the web UI HTTP server and REST API handlers."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from log_anonymizer.cli import build_parser
from log_anonymizer.web import create_server


@pytest.fixture
def web_server():
    """Start a local web server on port 0 (ephemeral port) for testing."""
    server = create_server("127.0.0.1", 0)
    host, port = server.server_address
    base_url = f"http://{host}:{port}"

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    yield base_url

    server.shutdown()
    server.server_close()
    thread.join()


def test_index_page(web_server: str) -> None:
    req = urllib.request.Request(f"{web_server}/")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        assert "text/html" in resp.headers["Content-Type"]
        html_content = resp.read().decode("utf-8")
        assert "Log Anonymizer" in html_content
        assert "input-text" in html_content
        assert "output-text" in html_content
        assert "Live Playground" in html_content
        assert "Local Batch Manager" in html_content
        assert (
            "Config &amp; Custom Rules" in html_content or "Config & Custom Rules" in html_content
        )
        assert "Reversible Mapping Portal" in html_content


def test_get_detectors_api(web_server: str) -> None:
    req = urllib.request.Request(f"{web_server}/api/detectors")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        assert "application/json" in resp.headers["Content-Type"]
        data = json.loads(resp.read().decode("utf-8"))
        assert "detectors" in data
        detectors = data["detectors"]
        assert len(detectors) > 0

        kinds = {d["kind"] for d in detectors}
        assert "email" in kinds
        assert "ipv4" in kinds
        assert "credit_card" in kinds


def test_post_anonymize_default_redact(web_server: str) -> None:
    payload = {
        "text": "User alice@example.com connected from 192.168.1.1",
        "mode": "redact",
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{web_server}/api/anonymize",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        assert res["anonymized_text"] == "User [REDACTED:EMAIL] connected from [REDACTED:IPV4]"
        assert res["counts"] == {"email": 1, "ipv4": 1}
        assert res["total"] == 2


def test_post_anonymize_hash_mode(web_server: str) -> None:
    payload = {
        "text": "User alice@example.com",
        "mode": "hash",
        "hash_key": "mysecret",
        "hash_length": 8,
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{web_server}/api/anonymize",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        assert res["anonymized_text"].startswith("User [EMAIL:")
        assert len(res["anonymized_text"]) == len("User [EMAIL:12345678]")
        assert res["counts"] == {"email": 1}
        assert res["total"] == 1


def test_post_anonymize_placeholder_mode(web_server: str) -> None:
    payload = {
        "text": "Emails: foo@example.com and bar@example.com",
        "mode": "placeholder",
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{web_server}/api/anonymize",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        assert res["anonymized_text"] == "Emails: <<<EMAIL_1>>> and <<<EMAIL_2>>>"
        assert res["counts"] == {"email": 2}
        assert res["total"] == 2


def test_post_anonymize_selective_detectors(web_server: str) -> None:
    payload = {
        "text": "User alice@example.com from 192.168.1.10",
        "mode": "redact",
        "detectors": ["email"],
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{web_server}/api/anonymize",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        assert res["anonymized_text"] == "User [REDACTED:EMAIL] from 192.168.1.10"
        assert res["counts"] == {"email": 1}
        assert res["total"] == 1


def test_post_anonymize_json_mode(web_server: str) -> None:
    payload = {
        "text": '{"user": "alice@example.com", "ip": "10.0.0.1"}',
        "mode": "redact",
        "parse_json": True,
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{web_server}/api/anonymize",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        data = json.loads(res["anonymized_text"])
        assert data["user"] == "[REDACTED:EMAIL]"
        assert data["ip"] == "[REDACTED:IPV4]"
        assert res["counts"] == {"email": 1, "ipv4": 1}


def test_post_anonymize_invalid_json(web_server: str) -> None:
    req = urllib.request.Request(
        f"{web_server}/api/anonymize",
        data=b"not a valid json",
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)

    assert exc_info.value.code == 400
    res = json.loads(exc_info.value.read().decode("utf-8"))
    assert "Invalid JSON" in res["error"]


def test_post_anonymize_invalid_mode(web_server: str) -> None:
    payload = {"text": "foo", "mode": "invalid_mode_name"}
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{web_server}/api/anonymize",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)

    assert exc_info.value.code == 400
    res = json.loads(exc_info.value.read().decode("utf-8"))
    assert "mode" in res["error"].lower() or "unknown" in res["error"].lower()


def test_api_mapping_get_and_post(web_server: str) -> None:
    # 1. Clear mapping
    req = urllib.request.Request(
        f"{web_server}/api/mapping",
        data=json.dumps({"action": "clear"}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200

    # 2. Anonymize text in placeholder mode to populate mapping
    anon_payload = {
        "text": "User alice@example.com connected from 10.0.0.1",
        "mode": "placeholder",
    }
    req = urllib.request.Request(
        f"{web_server}/api/anonymize",
        data=json.dumps(anon_payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        anonymized_text = res["anonymized_text"]
        assert "<<<EMAIL_1>>>" in anonymized_text

    # 3. GET /api/mapping
    req = urllib.request.Request(f"{web_server}/api/mapping")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert "mapping" in data
        assert data["mapping"]["<<<EMAIL_1>>>"] == "alice@example.com"
        assert data["count"] >= 1

    # 4. GET /api/mapping?q=EMAIL
    req = urllib.request.Request(f"{web_server}/api/mapping?q=EMAIL")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert "<<<EMAIL_1>>>" in data["mapping"]

    # 5. POST /api/mapping (revert)
    revert_payload = {"action": "revert", "text": anonymized_text}
    req = urllib.request.Request(
        f"{web_server}/api/mapping",
        data=json.dumps(revert_payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert data["reverted_text"] == "User alice@example.com connected from 10.0.0.1"
        assert data["replaced_count"] == 2

    # 6. POST /api/mapping (export)
    req = urllib.request.Request(
        f"{web_server}/api/mapping",
        data=json.dumps({"action": "export"}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert "json_str" in data
        assert "alice@example.com" in data["json_str"]


def test_api_batch_post(web_server: str, tmp_path) -> None:
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    log1 = logs_dir / "app1.log"
    log1.write_text("User foo@example.com logged in\n", encoding="utf-8")
    log2 = logs_dir / "app2.log"
    log2.write_text("Failed IP 192.168.1.100\n", encoding="utf-8")

    out_dir = tmp_path / "out"

    payload = {
        "input": str(logs_dir),
        "output": str(out_dir),
        "mode": "redact",
        "recursive": True,
        "glob": "*.log",
    }
    req = urllib.request.Request(
        f"{web_server}/api/batch",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        assert res["success"] is True
        assert res["files_count"] == 2
        assert res["counts"]["email"] == 1
        assert res["counts"]["ipv4"] == 1

    out_file1 = out_dir / "app1.log"
    assert out_file1.exists()
    assert "[REDACTED:EMAIL]" in out_file1.read_text(encoding="utf-8")

    req_err = urllib.request.Request(
        f"{web_server}/api/batch",
        data=json.dumps({"input": str(tmp_path / "nonexistent")}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req_err)
    assert exc_info.value.code == 400


def test_api_config_get_and_post(web_server: str, tmp_path) -> None:
    config_file = tmp_path / ".log-anonymizer.toml"

    req = urllib.request.Request(f"{web_server}/api/config?path={config_file}")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        assert res["config_file"] == str(config_file)
        assert res["exists"] is False

    raw_toml = '[tool.log-anonymizer]\nmode = "hash"\nglob = "*.txt"\n'
    payload = {"config_file": str(config_file), "raw_toml": raw_toml}
    req = urllib.request.Request(
        f"{web_server}/api/config",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        assert res["success"] is True
        assert config_file.exists()

    req = urllib.request.Request(f"{web_server}/api/config?path={config_file}")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        assert res["exists"] is True
        assert res["config"].get("mode") == "hash"

    payload_invalid = {"config_file": str(config_file), "raw_toml": "invalid toml [[["}
    req_err = urllib.request.Request(
        f"{web_server}/api/config",
        data=json.dumps(payload_invalid).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req_err)
    assert exc_info.value.code == 400


def test_api_custom_rules_post(web_server: str, tmp_path) -> None:
    rule_toml = """[[rules]]
name = "customer_id"
kind = "customer_id"
pattern = 'CUST-\\d{4}'
"""
    test_text = "Customer CUST-9999 logged in from portal."
    save_path = tmp_path / "custom_rules.toml"

    payload = {
        "rule_toml": rule_toml,
        "test_text": test_text,
        "save_path": str(save_path),
    }

    req = urllib.request.Request(
        f"{web_server}/api/rules/custom",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        res = json.loads(resp.read().decode("utf-8"))
        assert res["valid"] is True
        assert res["rules_count"] == 1
        assert len(res["matches"]) == 1
        assert res["matches"][0]["matched_text"] == "CUST-9999"
        assert res["anonymized_text"] == "Customer [REDACTED:CUSTOMER_ID] logged in from portal."
        assert save_path.exists()

    invalid_toml = """[[rules]]
name = "bad_rule"
kind = "bad"
pattern = '[unclosed_bracket'
"""
    req_err = urllib.request.Request(
        f"{web_server}/api/rules/custom",
        data=json.dumps({"rule_toml": invalid_toml}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req_err)
    assert exc_info.value.code == 400


def test_404_routes(web_server: str) -> None:
    req = urllib.request.Request(f"{web_server}/api/unknown_route")
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)
    assert exc_info.value.code == 404


def test_cli_web_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(["--web-ui", "--port", "8888", "--host", "0.0.0.0"])
    assert args.web_ui is True
    assert args.port == 8888
    assert args.host == "0.0.0.0"

    args_serve = parser.parse_args(["--serve"])
    assert args_serve.web_ui is True
