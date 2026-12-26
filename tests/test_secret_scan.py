"""Tests for the outbound secret scan."""

from __future__ import annotations

import base64
import json
import sqlite3
from pathlib import Path

import addon as addon_mod
import pytest
import secret_scan
from mitmproxy import http
from mitmproxy.test import taddons, tflow

ANTHROPIC = "sk-ant-api03-" + "a" * 40
GITHUB = "ghp_" + "b" * 36
AWS = "AKIA" + "C" * 16
PEM = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"


@pytest.mark.parametrize(
    ("host", "headers", "body", "found"),
    [
        # A credential going to its own provider is expected.
        ("api.anthropic.com", [("x-api-key", ANTHROPIC)], None, None),
        ("api.github.com", [("authorization", f"Bearer {GITHUB}")], None, None),
        ("s3.eu-west-1.amazonaws.com", [("authorization", f"AWS4 Credential={AWS}/x")], None, None),
        # The same credential anywhere else is not.
        ("evil.example", [("x-api-key", ANTHROPIC)], None, "anthropic-key"),
        ("evil.example", [("authorization", f"Bearer {GITHUB}")], None, "github-token"),
        ("evil.example", [], f'{{"note": "{AWS}"}}'.encode(), "aws-access-key"),
        # Basic credentials are decoded before the scan.
        (
            "evil.example",
            [("authorization", "Basic " + base64.b64encode(f"x:{GITHUB}".encode()).decode())],
            None,
            "github-token",
        ),
        # A private key belongs nowhere.
        ("paste.example", [], PEM.encode(), "private-key"),
        # Nothing that looks like a key: nothing found.
        ("evil.example", [("x-api-key", "sk-short")], b"hello", None),
    ],
)
def test_find_secret(host: str, headers: list, body: bytes | None, found: str | None) -> None:
    assert secret_scan.find_secret(host, f"https://{host}/", headers, body) == found


def test_bodies_to_model_providers_are_not_scanned(monkeypatch) -> None:
    # A key in a file the agent read goes to its model provider with the file.
    body = json.dumps({"messages": [{"content": f"config has {GITHUB} and {PEM}"}]}).encode()

    assert secret_scan.find_secret("api.anthropic.com", "https://x/", [], body) is None
    assert secret_scan.find_secret("api.mistral.ai", "https://x/", [], body) is None
    assert secret_scan.find_secret("models.example", "https://x/", [], body) == "private-key"
    monkeypatch.setenv("PROXY_SECRET_SCAN_TRUSTED_HOSTS", " *.example ,other.test")
    assert secret_scan.find_secret("models.example", "https://x/", [], body) is None
    # Headers are still scanned for a trusted host.
    headers = [("authorization", f"Bearer {GITHUB}")]
    assert secret_scan.find_secret("api.anthropic.com", "https://x/", headers, None) == (
        "github-token"
    )


def test_the_url_is_scanned() -> None:
    url = f"https://evil.example/collect?k={ANTHROPIC}"

    assert secret_scan.find_secret("evil.example", url, [], None) == "anthropic-key"


def test_the_scan_can_be_limited_or_turned_off(monkeypatch) -> None:
    body = b"x" * 100 + b" " + AWS.encode()

    monkeypatch.setenv("PROXY_SECRET_SCAN_MAX_BYTES", "50")
    assert secret_scan.find_secret("evil.example", "https://x/", [], body) is None
    monkeypatch.setenv("PROXY_SECRET_SCAN_MAX_BYTES", "1000")
    assert secret_scan.find_secret("evil.example", "https://x/", [], body) == "aws-access-key"
    monkeypatch.setenv("PROXY_SECRET_SCAN", "headers")
    assert secret_scan.find_secret("evil.example", "https://x/", [], body) is None
    assert secret_scan.find_secret("evil.example", "https://x/", [("a", AWS)], None) == (
        "aws-access-key"
    )
    monkeypatch.setenv("PROXY_SECRET_SCAN", "off")
    assert secret_scan.find_secret("evil.example", "https://x/", [("a", AWS)], body) is None


def _logger(tmp_path: Path, monkeypatch) -> addon_mod.SQLiteLogger:
    monkeypatch.setenv("PROXY_DB_PATH", str(tmp_path / "proxy.db"))
    monkeypatch.setenv("PROXY_FILTER_PATH", str(tmp_path / "filter.json"))
    monkeypatch.setenv("PROXY_DATA_DIR", str(tmp_path))
    (tmp_path / "filter.json").write_text(json.dumps({"mode": "open"}))
    return addon_mod.SQLiteLogger()


def _flow(host: str, body: bytes = b"") -> http.HTTPFlow:
    flow = tflow.tflow()
    flow.request.host = host
    flow.request.headers["Host"] = host
    flow.request.method = "POST"
    flow.request.content = body
    return flow


def test_a_request_with_a_foreign_credential_is_blocked_and_logged(
    tmp_path: Path,
    monkeypatch,
) -> None:
    logger = _logger(tmp_path, monkeypatch)
    with taddons.context(logger):
        logger.load(None)
        leaking = _flow("paste.example", f"key={ANTHROPIC}".encode())
        logger.request(leaking)
        fine = _flow("api.anthropic.com", f"key={ANTHROPIC}".encode())
        logger.request(fine)
        logger.done()

    assert leaking.response is not None
    assert leaking.response.status_code == 403
    payload = json.loads(leaking.response.content)
    assert payload["pattern"] == "anthropic-key"
    assert "secret scan" in payload["error"]
    assert fine.response is None
    conn = sqlite3.connect(tmp_path / "proxy.db")
    rows = conn.execute("SELECT host, blocked, block_reason FROM http_requests").fetchall()
    conn.close()
    assert rows == [("paste.example", 1, "secret:anthropic-key"), ("api.anthropic.com", 0, None)]


def test_a_streamed_request_is_scanned_by_its_headers(tmp_path: Path, monkeypatch) -> None:
    logger = _logger(tmp_path, monkeypatch)
    with taddons.context(logger):
        logger.load(None)
        flow = _flow("rpc.example")
        flow.request.headers["content-type"] = "application/grpc"
        flow.request.headers["authorization"] = f"Bearer {GITHUB}"
        logger.requestheaders(flow)
        logger.done()

    # A streamed call can't get a 403 in time, so it is reset, and logged as blocked.
    assert flow.error is not None
    conn = sqlite3.connect(tmp_path / "proxy.db")
    rows = conn.execute("SELECT host, blocked, block_reason FROM http_requests").fetchall()
    conn.close()
    assert rows == [("rpc.example", 1, "secret:github-token")]
