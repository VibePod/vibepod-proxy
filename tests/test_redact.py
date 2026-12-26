"""Secrets are redacted before the proxy writes them to its database."""

from __future__ import annotations

import gzip
import json
import logging
import os
import sqlite3
import threading
import time
import types
import zlib
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import addon as addon_mod
import brotli
import db as db_mod
import pytest
import redact
import zstandard
from db import ProxyDB, ScrubIncomplete, scrub_database
from mitmproxy import http
from mitmproxy.test import taddons, tflow

SECRET = "sk-test-0123456789abcdef"
REFRESH = "rt-test-fedcba9876543210"

# -- headers ---------------------------------------------------------------


def test_auth_headers_keep_their_scheme() -> None:
    assert redact.redact_headers(
        [
            ("Authorization", f"Bearer {SECRET}"),
            ("Proxy-Authorization", "Basic dXNlcjpwYXNz"),
            ("authorization", SECRET),
        ],
    ) == [
        ("Authorization", "Bearer <redacted>"),
        ("Proxy-Authorization", "Basic <redacted>"),
        ("authorization", "<redacted>"),
    ]


def test_key_and_token_headers_are_redacted() -> None:
    headers = [
        ("x-api-key", SECRET),
        ("x-goog-api-key", SECRET),
        ("api-key", SECRET),
        ("x-auth-token", SECRET),
        ("X-Amz-Security-Token", SECRET),
        ("openai-api-key", SECRET),
        ("x_client_secret", SECRET),
        ("x-password", SECRET),
    ]
    assert all(value == "<redacted>" for _, value in redact.redact_headers(headers))


def test_gateway_and_csrf_headers_are_redacted() -> None:
    headers = [
        ("cf-aig-authorization", f"Bearer {SECRET}"),
        ("helicone-auth", f"Bearer {SECRET}"),
        ("Ocp-Apim-Subscription-Key", SECRET),
        ("x-functions-key", SECRET),
        ("x-csrftoken", SECRET),
        ("x-goog-iap-jwt-assertion", SECRET),
    ]
    assert redact.redact_headers(headers) == [
        ("cf-aig-authorization", "Bearer <redacted>"),
        ("helicone-auth", "<redacted>"),
        ("Ocp-Apim-Subscription-Key", "<redacted>"),
        ("x-functions-key", "<redacted>"),
        ("x-csrftoken", "<redacted>"),
        ("x-goog-iap-jwt-assertion", "<redacted>"),
    ]


def test_urls_and_websocket_keys_in_headers_are_redacted() -> None:
    assert redact.redact_headers(
        [
            ("Location", f"https://app.example/cb?code={SECRET}&state=s"),
            ("Referer", f"https://app.example/cb?access_token={SECRET}"),
            ("Content-Location", f"/files?X-Goog-Signature={SECRET}"),
            (
                "Sec-WebSocket-Protocol",
                f"realtime, openai-insecure-api-key.{SECRET}, openai-beta.realtime-v1",
            ),
        ],
    ) == [
        ("Location", "https://app.example/cb?code=<redacted>&state=s"),
        ("Referer", "https://app.example/cb?access_token=<redacted>"),
        ("Content-Location", "/files?X-Goog-Signature=<redacted>"),
        (
            "Sec-WebSocket-Protocol",
            "realtime, openai-insecure-api-key.<redacted>, openai-beta.realtime-v1",
        ),
    ]
    untouched = [("Sec-WebSocket-Protocol", "graphql-ws,chat"), ("Location", "/next?page=2")]
    assert redact.redact_headers(untouched) == untouched


def test_cookie_names_survive_but_values_do_not() -> None:
    assert redact.redact_headers(
        [
            ("Cookie", f"session={SECRET}; theme=dark"),
            ("Set-Cookie", f"session={SECRET}; Path=/; HttpOnly"),
        ],
    ) == [
        ("Cookie", "session=<redacted>; theme=<redacted>"),
        ("Set-Cookie", "session=<redacted>; Path=/; HttpOnly"),
    ]


def test_nameless_cookies_and_bearer_subprotocols_are_redacted() -> None:
    assert redact.redact_headers(
        [
            ("Cookie", f"{SECRET}; theme=dark"),
            (
                "Sec-WebSocket-Protocol",
                f"v4.channel.k8s.io, base64url.bearer.authorization.k8s.io.{SECRET}",
            ),
        ],
    ) == [
        ("Cookie", "<redacted>; theme=<redacted>"),
        (
            "Sec-WebSocket-Protocol",
            "v4.channel.k8s.io, base64url.bearer.authorization.k8s.io.<redacted>",
        ),
    ]


def test_ordinary_and_pseudo_headers_are_untouched() -> None:
    headers = [
        (":authority", "api.anthropic.com"),
        (":path", "/v1/messages"),
        ("content-type", "application/json"),
        ("anthropic-ratelimit-tokens-remaining", "1000"),
        ("www-authenticate", 'Bearer realm="api"'),
        ("x-goog-api-client", "gl-node/22"),
        ("x-ratelimit-remaining-tokens", "1000"),
    ]
    assert redact.redact_headers(headers) == headers


# -- query strings ---------------------------------------------------------


def test_query_values_are_redacted_in_path_and_url() -> None:
    path = f"/v1/models?key={SECRET}&alt=sse&Access_Token={SECRET}&x-amz-signature=abc"
    assert redact.redact_url(path) == (
        "/v1/models?key=<redacted>&alt=sse&Access_Token=<redacted>&x-amz-signature=<redacted>"
    )
    url = f"https://example.com{path}#frag"
    assert redact.redact_url(url) == (
        "https://example.com/v1/models?key=<redacted>&alt=sse&Access_Token=<redacted>"
        "&x-amz-signature=<redacted>#frag"
    )
    assert redact.redact_url("/v1/messages") == "/v1/messages"
    assert redact.redact_url("/search?q=code+review&page=2") == "/search?q=code+review&page=2"


def test_query_column_in_mitmproxy_form_is_redacted() -> None:
    flow = tflow.tflow()
    flow.request.path = f"/x?key={SECRET}&b=c%20d&token=t"
    stored = str(flow.request.query)
    assert SECRET in stored
    assert redact.redact_query_column(stored) == (
        "MultiDictView[('key', '<redacted>'), ('b', 'c d'), ('token', '<redacted>')]"
    )
    assert redact.redact_query_column(f"code={SECRET}&state=x") == "code=<redacted>&state=x"


def test_query_names_are_compared_like_body_keys() -> None:
    names = [
        "accessToken",
        "auth",
        "jwt",
        "secret",
        "client_assertion",
        "X-Goog-Signature",
        "X-Goog-Credential",
        "X-Amz-Security-Token",
    ]
    path = "/o?" + "&".join(f"{name}={SECRET}" for name in names) + "&alt=media&max_tokens=5"
    assert redact.redact_url(path) == (
        "/o?" + "&".join(f"{name}=<redacted>" for name in names) + "&alt=media&max_tokens=5"
    )
    flow = tflow.tflow()
    flow.request.path = path
    stored = redact.redact_query_column(str(flow.request.query))
    assert SECRET not in stored
    assert "('alt', 'media')" in stored


def test_url_fragments_and_passwords_are_redacted() -> None:
    assert redact.redact_headers(
        [
            ("Location", f"https://app.example/cb#access_token={SECRET}&expires_in=3600"),
            ("Referer", f"https://app.example/#/cb?code={SECRET}&state=s"),
            ("Content-Location", f"https://user:{SECRET}@host.example/x?page=1#top"),
            ("Location", f"//user:{SECRET}@host.example/next"),
            ("Location", f"https://app.example/#access_token={SECRET}&state=return?view=1"),
            ("Referer", f"https://app.example/r?next=https://u:{SECRET}@h.example/"),
        ],
    ) == [
        ("Location", "https://app.example/cb#access_token=<redacted>&expires_in=3600"),
        ("Referer", "https://app.example/#/cb?code=<redacted>&state=s"),
        ("Content-Location", "https://user:<redacted>@host.example/x?page=1#top"),
        ("Location", "//user:<redacted>@host.example/next"),
        ("Location", "https://app.example/#access_token=<redacted>&state=return?view=1"),
        ("Referer", "https://app.example/r?next=https://u:<redacted>@h.example/"),
    ]
    for url in (
        "https://git@host.example/a#section",
        "/docs#token-rules",
        "mailto:a@b.example",
        "//host.example/path?page=1",
        "https://app.example/#/route?view=1",
    ):
        assert redact.redact_url(url) == url


def test_urls_inside_query_values_are_redacted() -> None:
    """A URL in a value (next=, redirect=) gets the URL rules, also percent-encoded."""
    cases = {
        f"https://app.example/r?next=https%3A%2F%2Fu%3A{SECRET}%40h.example%2F": (
            "https://app.example/r?next=https://u:<redacted>@h.example/"
        ),
        f"/r?next=https%253A%252F%252Fu%253A{SECRET}%2540h.example%252F&page=1": (
            "/r?next=https://u:<redacted>@h.example/&page=1"
        ),
        f"/login?next=%2Fcb%3Fcode%3D{SECRET}%26state%3Ds&lang=en": (
            "/login?next=/cb%3Fcode%3D<redacted>%26state%3Ds&lang=en"
        ),
        f"/login?next=/cb?code={SECRET}": "/login?next=/cb?code=<redacted>",
        f"https://app.example/#state=a?access_token={SECRET}": (
            "https://app.example/#state=a?access_token=<redacted>"
        ),
    }
    for url, redacted in cases.items():
        assert redact.redact_url(url) == redacted
        # the log and the scrub can both redact a stored URL: a second pass keeps it
        assert redact.redact_url(redacted) == redacted
    for url in (
        "/search?q=code+review&page=2",
        "/r?next=%2Fhome%3Ftab%3D1&q=100%25+a%20b",
        "/r?next=https%3A%2F%2Fgit%40h.example%2Fa",
    ):
        assert redact.redact_url(url) == url


def _next_value(url: str) -> str:
    """The ``next`` value a server form-decodes from the URL."""
    return parse_qs(urlsplit(url).query)["next"][0]


@pytest.mark.parametrize(
    ("url", "next_value"),
    [
        # a + sent encoded is a plus, a bare + a space; both stay what they were
        (
            f"/r?next=https%3A%2F%2Fu%3A{SECRET}%40h.example%2F%3Fq%3Da%2Bb%26code%3D{SECRET}",
            "https://u:<redacted>@h.example/?q=a+b&code=<redacted>",
        ),
        (
            f"/r?next=https%3A%2F%2Fh.example%2F%3Fq%3Da+b%26code%3D{SECRET}",
            "https://h.example/?q=a b&code=<redacted>",
        ),
        # an encoded password next to a secret sent as is
        (
            f"/r?next=https%3A%2F%2Fu%3A{SECRET}%40h.example%2F?code={SECRET}",
            "https://u:<redacted>@h.example/?code=<redacted>",
        ),
    ],
)
def test_a_redacted_url_value_decodes_to_the_same_url_with_its_secrets_redacted(
    url: str,
    next_value: str,
) -> None:
    redacted = redact.redact_url(url)
    assert SECRET not in redacted
    assert _next_value(redacted) == next_value
    assert redact.redact_url(redacted) == redacted


def test_a_secret_fragment_value_is_redacted_up_to_the_next_pair() -> None:
    assert redact.redact_url(f"/cb#access_token={SECRET}?part2&state=s") == (
        "/cb#access_token=<redacted>&state=s"
    )
    assert redact.redact_url(f"/#/cb?code={SECRET}?x") == "/#/cb?code=<redacted>"


def test_urls_nested_too_deep_are_redacted_and_never_recurse_without_end() -> None:
    assert redact.redact_url("/x" + "?a=" * 7 + "v").endswith("=<redacted>")
    assert redact.redact_url("/x" + "?a=" * 5000 + "v").endswith("=<redacted>")
    assert redact.redact_url("/x?q=" + "%25" * 5000) == "/x?q=" + "%25" * 5000


def test_query_column_redacts_urls_inside_values() -> None:
    raw = f"next=https://u:{SECRET}@h.example/&page=1"
    assert redact.redact_query_column(raw) == "next=https://u:<redacted>@h.example/&page=1"
    flow = tflow.tflow()
    flow.request.path = f"/r?next=https%3A%2F%2Fu%3A{SECRET}%40h.example%2F&page=1"
    stored = redact.redact_query_column(str(flow.request.query))
    assert SECRET not in stored
    assert stored == ("MultiDictView[('next', 'https://u:<redacted>@h.example/'), ('page', '1')]")


# -- bodies ----------------------------------------------------------------

_JSON = [("content-type", "application/json; charset=utf-8")]
_FORM = [("content-type", "application/x-www-form-urlencoded")]


def test_token_response_is_redacted() -> None:
    body = json.dumps(
        {
            "access_token": SECRET,
            "refresh_token": REFRESH,
            "id_token": "eyJ.x.y",
            "expires_in": 3600,
            "token_type": "Bearer",
        },
    ).encode()
    out = json.loads(redact.redact_body(body, _JSON))
    assert out == {
        "access_token": "<redacted>",
        "refresh_token": "<redacted>",
        "id_token": "<redacted>",
        "expires_in": 3600,
        "token_type": "Bearer",
    }


def test_nested_and_camel_case_keys_are_redacted() -> None:
    body = json.dumps(
        {"claudeAiOauth": {"accessToken": SECRET, "refreshToken": REFRESH, "scopes": ["a"]}},
    ).encode()
    out = json.loads(redact.redact_body(body, _JSON))
    assert out == {
        "claudeAiOauth": {
            "accessToken": "<redacted>",
            "refreshToken": "<redacted>",
            "scopes": ["a"],
        },
    }


def test_bare_token_needs_an_expiry_next_to_it() -> None:
    copilot = json.dumps({"token": SECRET, "expires_at": 1700000000}).encode()
    assert json.loads(redact.redact_body(copilot, _JSON))["token"] == "<redacted>"
    logprobs = json.dumps({"logprobs": [{"token": "Hello", "logprob": -0.1}]}).encode()
    assert redact.redact_body(logprobs, _JSON) == logprobs


@pytest.mark.parametrize(
    ("headers", "body", "kept"),
    [
        # Claude Code: the long-lived key minted from an OAuth login.
        (_JSON, {"raw_key": SECRET, "name": "cli"}, "cli"),
        # Codex: the id_token it trades for an API key.
        (
            _FORM,
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange"
            f"&subject_token={SECRET}&subject_token_type=id_token",
            "subject_token_type=id_token",
        ),
        # Google: a signed JWT for a service account, as body or client assertion.
        (_FORM, f"grant_type=jwt-bearer&assertion={SECRET}", "grant_type=jwt-bearer"),
        (_JSON, {"client_assertion": SECRET, "client_id": "app"}, "app"),
        # GitHub: the device code polled for a token.
        (_FORM, f"client_id=Iv1&device_code={SECRET}", "client_id=Iv1"),
        # AWS SSO (Bedrock) and container credentials.
        (
            _JSON,
            {
                "roleCredentials": {
                    "accessKeyId": "ASIAEXAMPLE",
                    "secretAccessKey": SECRET,
                    "sessionToken": REFRESH,
                    "expiration": 1,
                },
            },
            "ASIAEXAMPLE",
        ),
        (
            _JSON,
            {
                "AccessKeyId": "ASIAEXAMPLE",
                "SecretAccessKey": SECRET,
                "Token": REFRESH,
                "Expiration": "2026-12-16T00:00:00Z",
            },
            "ASIAEXAMPLE",
        ),
        # Keys in an environment block, and a secret key holding a structure.
        (_JSON, {"env": {"ANTHROPIC_API_KEY": SECRET, "HOME": "/root"}}, "/root"),
        (_JSON, {"client_secret": {"value": SECRET, "rotated": [REFRESH]}}, "client_secret"),
    ],
)
def test_credentials_of_agent_logins_are_redacted(headers, body, kept) -> None:
    raw = (body if isinstance(body, str) else json.dumps(body)).encode()
    out = redact.redact_body(raw, headers)
    assert SECRET.encode() not in out
    assert REFRESH.encode() not in out
    assert kept.encode() in out


def test_bare_token_next_to_a_type_hint_is_redacted() -> None:
    # RFC 7009 revocation and RFC 7662 introspection.
    revoke = f"token={SECRET}&token_type_hint=refresh_token".encode()
    assert redact.redact_body(revoke, _FORM) == (b"token=<redacted>&token_type_hint=refresh_token")
    introspect = json.dumps({"token": SECRET, "token_type_hint": "access_token"}).encode()
    assert json.loads(redact.redact_body(introspect, _JSON))["token"] == "<redacted>"


def test_header_style_keys_and_more_password_names_are_redacted() -> None:
    body = json.dumps(
        {
            "tools": [
                {
                    "type": "mcp",
                    "server_url": "https://mcp.example",
                    "authorization": SECRET,
                    "headers": {
                        "Authorization": f"Bearer {SECRET}",
                        "Proxy-Authorization": SECRET,
                        "Cookie": f"sid={SECRET}",
                        "Set-Cookie": f"sid={SECRET}",
                    },
                },
            ],
            "user": {
                "password_confirmation": SECRET,
                "new_password_confirmation": SECRET,
                "ssh_passphrase": SECRET,
            },
        },
    ).encode()
    out = redact.redact_body(body, _JSON)
    assert SECRET.encode() not in out
    assert json.loads(out)["tools"][0]["server_url"] == "https://mcp.example"
    form = f"authorization={SECRET}&cookie={SECRET}&page=2".encode()
    assert redact.redact_body(form, _FORM) == b"authorization=<redacted>&cookie=<redacted>&page=2"


def test_token_counters_are_not_secrets() -> None:
    body = json.dumps(
        {
            "max_tokens": 1024,
            "api_key": SECRET,
            "thinking": {"budget_tokens": 512},
            "usage": {"input_tokens": 5, "output_tokens": 7, "cache_read_input_tokens": 0},
            "next_page": "p2",
        },
    ).encode()
    assert json.loads(redact.redact_body(body, _JSON)) == {
        "max_tokens": 1024,
        "api_key": "<redacted>",
        "thinking": {"budget_tokens": 512},
        "usage": {"input_tokens": 5, "output_tokens": 7, "cache_read_input_tokens": 0},
        "next_page": "p2",
    }


def test_tool_schemas_keep_their_properties() -> None:
    body = json.dumps(
        {
            "tools": [
                {
                    "name": "login",
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "password": {"type": "string", "description": "The password"},
                            "api_key": {"type": "string"},
                            "token": {"$ref": "#/$defs/token"},
                        },
                        "$defs": {"token": {"type": "string"}},
                        "required": ["password"],
                    },
                },
            ],
            "functions": [
                {"parameters": {"type": "object", "properties": {"client_secret": {}}}},
            ],
        },
    ).encode()
    assert redact.redact_body(body, _JSON) == body
    # Data that happens to sit under "properties" is still checked.
    event = json.dumps({"properties": {"api_key": SECRET, "plan": "pro"}}).encode()
    assert json.loads(redact.redact_body(event, _JSON)) == {
        "properties": {"api_key": "<redacted>", "plan": "pro"},
    }


def test_only_schemas_keep_secret_named_properties() -> None:
    body = json.dumps(
        {
            "auth": {"type": "bearer", "token": SECRET},
            "event": "signup",
            "properties": {
                "password": {"value": SECRET},
                "api_key": SECRET,
                "pin_token": 1234,
                "client_secret": {"type": "STRING", "description": "Gemini's capitals"},
                "access_token": {"type": ["string", "null"]},
                "refresh_token": {"anyOf": [{"type": "string"}]},
            },
        },
    ).encode()
    assert json.loads(redact.redact_body(body, _JSON)) == {
        "auth": {"type": "<redacted>", "token": "<redacted>"},
        "event": "signup",
        "properties": {
            "password": {"value": "<redacted>"},
            "api_key": "<redacted>",
            "pin_token": "<redacted>",
            "client_secret": {"type": "STRING", "description": "Gemini's capitals"},
            "access_token": {"type": ["string", "null"]},
            "refresh_token": {"anyOf": [{"type": "string"}]},
        },
    }


@pytest.mark.parametrize(
    "key",
    [
        "password_",
        "auth_",
        "_auth",
        "api__key",
        "raw__key",
        "access_token_",
        "device__code",
        "JWT_",
        "client-secret-",
        " api_key ",
        "refresh_\\u0074oken",
        "api\\u005fkey",
        "password\\n",
        "access_token\\t",
        "\\nraw_key",
        "jwt\\r",
        "\\fauth",
        "refresh_token\\f",
        "api_key\\u000b",
        "device_code\\u000C",
        "client_secret\\u0009 \\n",
        "\\\\token",
    ],
)
def test_every_key_the_rules_accept_is_found_before_parsing(key: str) -> None:
    body = ('{"' + key + '": "sekrit"}').encode()
    name = next(iter(json.loads(body)))
    assert redact.is_secret_name(name)
    out = redact.redact_body(body, _JSON)
    assert b"sekrit" not in out
    assert json.loads(out) == {name: "<redacted>"}


@pytest.mark.parametrize(
    ("body", "stored"),
    [
        (b'{"password": "hunter2", "password": ""}', {"password": ""}),
        (b'{"data": {"api_key": "hunter2"}, "data": 1}', {"data": 1}),
        (b'[{"x": 1, "x": {"token": "hunter2"}, "x": 2}]', [{"x": 2}]),
    ],
)
def test_a_repeated_member_name_never_keeps_an_unchecked_value(body: bytes, stored) -> None:
    """json.loads keeps the last of a repeated name; the earlier values are not stored."""
    for redactor in (redact.redact_body, redact.safe_body):
        out = redactor(body, _JSON)
        assert b"hunter2" not in out
        assert json.loads(out) == stored
    envelope = bytes([0]) + len(body).to_bytes(4, "big") + body
    out = redact.redact_body(envelope, [("content-type", "application/connect+json")])
    assert b"hunter2" not in out
    assert out[0] == 0
    assert int.from_bytes(out[1:5], "big") == len(out) - 5
    assert json.loads(out[5:]) == stored


def test_llm_requests_are_not_parsed(monkeypatch) -> None:
    request = json.dumps(
        {
            "model": "claude-opus-5-5",
            "max_tokens": 32000,
            "prompt_cache_key": "k",
            "thinking": {"type": "enabled", "budget_tokens": 1024},
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "where does the code keep the token"},
                        {"type": "text", "text": 'a "password": key in prose'},
                        {"type": "text", "text": "C:\\token\nthe\tpassword\n"},
                    ],
                },
                {"role": "assistant", "content": [{"type": "thinking", "signature": "Eq"}]},
            ],
            "tools": [{"name": "Bash", "input_schema": {"type": "object"}}],
        },
    ).encode()

    def parse(*_args, **_kwargs):
        raise AssertionError("the body was parsed")

    monkeypatch.setattr(redact.json, "loads", parse)
    assert redact.redact_body(request, _JSON) is request
    assert redact.redact_body(gzip.compress(request), [*_JSON, ("content-encoding", "gzip")])


def test_lone_surrogates_survive_redaction() -> None:
    body = b'{"access_token":"x","text":"cut off \\ud83d"}'
    out = redact.safe_body(body, _JSON)
    assert json.loads(out) == {"access_token": "<redacted>", "text": "cut off \ud83d"}


def test_json_sent_as_text_plain_is_sniffed() -> None:
    body = json.dumps({"refresh_token": REFRESH}).encode()
    out = redact.redact_body(body, [("content-type", "text/plain;charset=UTF-8")])
    assert json.loads(out) == {"refresh_token": "<redacted>"}


def test_form_body_is_redacted() -> None:
    body = f"grant_type=refresh_token&refresh_token={REFRESH}&client_id=app".encode()
    assert redact.redact_body(body, _FORM) == (
        b"grant_type=refresh_token&refresh_token=<redacted>&client_id=app"
    )
    copilot = f"token={SECRET}&expires_in=60".encode()
    assert redact.redact_body(copilot, _FORM) == b"token=<redacted>&expires_in=60"


def test_free_text_and_other_bodies_are_untouched() -> None:
    conversation = json.dumps(
        {"messages": [{"role": "user", "content": f"my password is {SECRET}"}]},
    ).encode()
    assert redact.redact_body(conversation, _JSON) == conversation
    plain = f"access_token={SECRET}".encode()
    assert redact.redact_body(plain, [("content-type", "text/plain")]) == plain
    binary = b"\x00\x01access_token\x02"
    assert redact.redact_body(binary, [("content-type", "application/grpc")]) == binary


def test_invalid_json_with_a_secret_key_is_not_stored() -> None:
    broken = b'{"access_token": "' + SECRET.encode()
    assert redact.redact_body(broken, _JSON) == b"<redaction failed>"
    # Nothing says a text/plain or untyped body is JSON.
    for headers in ([("content-type", "text/plain")], []):
        assert redact.redact_body(broken, headers) == broken


def test_invalid_json_without_secret_keys_and_oversize_bodies_are_stored_unchanged() -> None:
    broken = b'{"model": "m", "messages": [{"role": "user", "content": "cut o'
    assert redact.redact_body(broken, _JSON) == broken
    big = json.dumps({"access_token": SECRET, "pad": "x" * redact.BODY_LIMIT}).encode()
    assert redact.redact_body(big, _JSON) == big


def test_json_after_a_byte_order_mark_is_sniffed() -> None:
    body = b"\xef\xbb\xbf" + json.dumps({"api_key": SECRET}).encode()
    for headers in ([("content-type", "text/plain")], [], _JSON):
        assert json.loads(redact.redact_body(body, headers)) == {"api_key": "<redacted>"}


def test_json_without_content_type_is_sniffed() -> None:
    body = json.dumps({"refresh_token": REFRESH}).encode()
    assert json.loads(redact.redact_body(body, []))["refresh_token"] == "<redacted>"


def test_compressed_bodies_are_redacted_and_recompressed() -> None:
    body = json.dumps({"access_token": SECRET}).encode()
    for encoding, compress, decompress in (
        ("gzip", gzip.compress, gzip.decompress),
        ("br", brotli.compress, brotli.decompress),
        (
            "zstd",
            zstandard.ZstdCompressor().compress,
            lambda data: zstandard.ZstdDecompressor().decompress(data),
        ),
    ):
        out = redact.redact_body(compress(body), [*_JSON, ("content-encoding", encoding)])
        assert SECRET.encode() not in out
        assert json.loads(decompress(out)) == {"access_token": "<redacted>"}


def test_every_gzip_member_and_zstd_frame_is_redacted() -> None:
    first, second = b'{"a":1,', f'"access_token":"{SECRET}"}}'.encode()
    members = gzip.compress(first) + gzip.compress(second)
    out = redact.redact_body(members, [*_JSON, ("content-encoding", "gzip")])
    assert json.loads(gzip.decompress(out)) == {"a": 1, "access_token": "<redacted>"}
    compressor = zstandard.ZstdCompressor()
    frames = compressor.compress(first) + compressor.compress(second)
    out = redact.redact_body(frames, [*_JSON, ("content-encoding", "zstd")])
    assert json.loads(zstandard.ZstdDecompressor().decompress(out)) == {
        "a": 1,
        "access_token": "<redacted>",
    }


def test_stacked_encodings_are_undone_and_redone() -> None:
    body = json.dumps({"access_token": SECRET}).encode()
    stacked = brotli.compress(gzip.compress(body))
    for encoding in (
        [("content-encoding", "gzip, br")],
        [("content-encoding", "gzip"), ("Content-Encoding", "br")],
    ):
        out = redact.redact_body(stacked, [*_JSON, *encoding])
        assert json.loads(gzip.decompress(brotli.decompress(out))) == {
            "access_token": "<redacted>",
        }
    out = redact.redact_body(
        gzip.compress(body),
        [*_JSON, ("content-encoding", "gzip"), ("content-encoding", "identity")],
    )
    assert json.loads(gzip.decompress(out)) == {"access_token": "<redacted>"}


def test_json_that_cannot_be_decoded_is_not_stored() -> None:
    body = json.dumps({"access_token": SECRET}).encode()
    for content, encoding in (
        (gzip.compress(body)[:-12], "gzip"),
        (gzip.compress(body) + b"trailing", "gzip"),
        (b"\x1f\x8bnot gzip", "gzip"),
        (body, "compress"),
    ):
        headers = [*_JSON, ("content-encoding", encoding)]
        assert redact.redact_body(content, headers) == b"<redaction failed>"
    # Without a JSON or form type nothing says it holds a secret.
    assert redact.redact_body(b"\x1f\x8bnot gzip", [("content-encoding", "gzip")]) == (
        b"\x1f\x8bnot gzip"
    )


def test_cut_off_zstd_is_not_stored() -> None:
    body = json.dumps({"access_token": SECRET, "pad": "x" * 5000}).encode()
    compressor = zstandard.ZstdCompressor()
    frame = compressor.compress(body)
    headers = [*_JSON, ("content-encoding", "zstd")]
    for cut in (frame[:-6], frame[:-1], compressor.compress(b"{") + frame[:-6]):
        assert redact.redact_body(cut, headers) == b"<redaction failed>"
    # A skippable frame is a whole frame.
    skippable = (0x184D2A50).to_bytes(4, "little") + (3).to_bytes(4, "little") + b"abc"
    out = redact.redact_body(skippable + frame, headers)
    assert json.loads(zstandard.ZstdDecompressor().decompress(out))["access_token"] == "<redacted>"


def test_gzip_with_nul_padding_is_redacted() -> None:
    body = json.dumps({"access_token": SECRET}).encode()
    padded = gzip.compress(body) + b"\0" * 8 + gzip.compress(b" ") + b"\0" * 3
    out = redact.redact_body(padded, [*_JSON, ("content-encoding", "gzip")])
    assert json.loads(gzip.decompress(out)) == {"access_token": "<redacted>"}


def test_many_gzip_members_cost_linear_time(monkeypatch) -> None:
    fed: list[int] = []

    class Spy:
        def __init__(self, *args) -> None:
            self._real = zlib.decompressobj(*args)

        def decompress(self, data, max_length=0):
            fed.append(len(data))
            return self._real.decompress(data, max_length)

        def __getattr__(self, name):
            return getattr(self._real, name)

    monkeypatch.setattr(
        redact,
        "zlib",
        types.SimpleNamespace(decompressobj=Spy, error=zlib.error, compress=zlib.compress),
    )
    members = gzip.compress(b"", mtime=0) * 20_000 + gzip.compress(b'{"access_token":"x"}')
    out = redact.redact_body(members, [*_JSON, ("content-encoding", "gzip")])
    # Each member's decompressor got little more than the member itself.
    assert sum(fed) <= 8 * len(members)
    assert json.loads(gzip.decompress(out)) == {"access_token": "<redacted>"}


def test_redacted_bodies_are_compressed_quickly_without_mitmproxy(monkeypatch) -> None:
    from mitmproxy.net import encoding

    def refuse(*_args, **_kwargs):
        raise AssertionError("mitmproxy's encoder keeps the last body in a cache")

    monkeypatch.setattr(encoding, "encode", refuse)
    real_brotli = brotli.compress
    qualities: list[int] = []

    def spy_brotli(data, **kwargs):
        qualities.append(kwargs.get("quality", 11))
        return real_brotli(data, **kwargs)

    monkeypatch.setattr(brotli, "compress", spy_brotli)
    body = json.dumps({"access_token": SECRET}).encode()
    zstd = zstandard.ZstdCompressor()
    for name, compress, decompress in (
        ("gzip", gzip.compress, gzip.decompress),
        ("x-gzip", gzip.compress, gzip.decompress),
        ("deflate", zlib.compress, zlib.decompress),
        ("br", real_brotli, brotli.decompress),
        ("zstd", zstd.compress, lambda data: zstandard.ZstdDecompressor().decompress(data)),
    ):
        out = redact.redact_body(compress(body), [*_JSON, ("content-encoding", name)])
        assert json.loads(decompress(out)) == {"access_token": "<redacted>"}
    # Brotli's default quality takes about a second for 500 KiB.
    assert qualities == [4]


def _envelope(flags: int, message: bytes) -> bytes:
    return bytes([flags]) + len(message).to_bytes(4, "big") + message


@pytest.mark.parametrize(
    "media_type",
    ["application/connect+json", "application/grpc+json", "application/grpc-web+json"],
)
def test_streaming_rpc_messages_are_redacted_one_by_one(media_type: str) -> None:
    headers = [("content-type", media_type)]
    first = json.dumps({"accessToken": SECRET}).encode()
    second = json.dumps({"text": "hi"}).encode()
    end = json.dumps({"metadata": {"x-api-key": [SECRET]}}).encode()
    trailers = b"grpc-status: 0\r\nx-api-key: " + SECRET.encode() + b"\r\n"
    body = (
        _envelope(0, first) + _envelope(0, second) + _envelope(2, end) + _envelope(0x80, trailers)
    )
    assert redact.redact_body(body, headers) == (
        _envelope(0, b'{"accessToken":"<redacted>"}')
        + _envelope(0, second)
        + _envelope(2, end)
        + _envelope(0x80, trailers)
    )
    plain = _envelope(0, second) + _envelope(0, b"not json, but no key either")
    assert redact.redact_body(plain, headers) is plain


def test_streaming_rpc_messages_that_cannot_be_checked_are_not_stored() -> None:
    headers = [("content-type", "application/connect+json")]
    message = json.dumps({"accessToken": SECRET}).encode()
    for body in (
        _envelope(0, message)[:-3],
        _envelope(0, message) + b"\0\0",
        _envelope(1, gzip.compress(message)),
        _envelope(0, b'{"accessToken": "' + SECRET.encode()),
    ):
        assert redact.redact_body(body, headers) == b"<redaction failed>"


def _spy_brotli(monkeypatch) -> list[int]:
    """Record how much each Decompressor.process call returns."""
    outputs: list[int] = []
    real = brotli.Decompressor

    class Spy:
        def __init__(self) -> None:
            self._real = real()

        def process(self, data, **kwargs):
            out = self._real.process(data, **kwargs)
            outputs.append(len(out))
            return out

        def is_finished(self) -> bool:
            return self._real.is_finished()

    if hasattr(real(), "can_accept_more_data"):
        Spy.can_accept_more_data = lambda self: self._real.can_accept_more_data()
    monkeypatch.setattr(brotli, "Decompressor", Spy)
    return outputs


def test_brotli_output_is_bounded_per_call(monkeypatch) -> None:
    bomb = brotli.compress(b"\0" * (32 * 1024 * 1024), quality=5)
    assert len(bomb) < 1024
    outputs = _spy_brotli(monkeypatch)
    assert redact.redact_body(bomb, [*_JSON, ("content-encoding", "br")]) == bomb
    # One call returns at most one meta-block (16 MiB), or the output limit.
    assert outputs
    assert max(outputs) <= 16 * 1024 * 1024
    assert sum(outputs) <= redact.BODY_LIMIT + 16 * 1024 * 1024


def test_other_bodies_are_never_decompressed(monkeypatch) -> None:
    outputs = _spy_brotli(monkeypatch)
    page = brotli.compress(b"<html>" + b"a" * 10000)
    headers = [("content-type", "text/html"), ("content-encoding", "br")]
    assert redact.redact_body(page, headers) == page
    assert outputs == []


def test_large_brotli_json_needs_the_output_limit() -> None:
    body = json.dumps({"access_token": SECRET, "pad": os.urandom(100_000).hex()}).encode()
    encoded = brotli.compress(body)
    assert len(encoded) > redact.BROTLI_STEP_LIMIT
    out = redact.redact_body(encoded, [*_JSON, ("content-encoding", "br")])
    if hasattr(brotli.Decompressor(), "can_accept_more_data"):
        assert json.loads(brotli.decompress(out))["access_token"] == "<redacted>"
    else:
        assert out == b"<redaction failed>"


def test_decompression_stops_at_the_limit() -> None:
    bomb = gzip.compress(b'{"access_token": "x", "pad": "' + b"a" * (redact.BODY_LIMIT * 4) + b'"}')
    headers = [*_JSON, ("content-encoding", "gzip")]
    assert len(bomb) < redact.BODY_LIMIT
    assert redact.redact_body(bomb, headers) == bomb


def test_redaction_errors_store_a_marker(monkeypatch) -> None:
    def boom(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(redact, "_redact_body", boom)
    monkeypatch.setattr(redact, "redact_headers", boom)
    assert redact.safe_body(SECRET.encode(), []) == b"<redaction failed>"
    assert redact.safe_headers([("x-api-key", SECRET)]) == [("<redaction failed>", "")]
    assert redact.safe_text(boom, SECRET) == "<redaction failed>"


# -- the addon writes no secrets -------------------------------------------


def _db_bytes(path: Path) -> bytes:
    data = path.read_bytes()
    wal = path.with_name(path.name + "-wal")
    return data + (wal.read_bytes() if wal.exists() else b"")


def _logger(tmp_path: Path, monkeypatch) -> addon_mod.SQLiteLogger:
    monkeypatch.setenv("PROXY_DB_PATH", str(tmp_path / "proxy.db"))
    monkeypatch.setenv("PROXY_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("PROXY_FILTER_PATH", str(tmp_path / "filter.json"))
    (tmp_path / "filter.json").write_text(json.dumps({"mode": "open"}))
    return addon_mod.SQLiteLogger()


def _token_flow() -> http.HTTPFlow:
    flow = tflow.tflow()
    flow.request.host = "auth.example.com"
    flow.request.method = "POST"
    flow.request.path = f"/oauth/token?client_secret={SECRET}"
    flow.request.headers["Authorization"] = f"Bearer {SECRET}"
    flow.request.headers["content-type"] = "application/x-www-form-urlencoded"
    flow.request.content = f"grant_type=refresh_token&refresh_token={REFRESH}".encode()
    return flow


def _token_response() -> http.Response:
    # make() encodes the content as its content-encoding says.
    return http.Response.make(
        302,
        json.dumps({"access_token": SECRET, "refresh_token": REFRESH}).encode(),
        {
            "content-type": "application/json",
            "content-encoding": "gzip",
            "set-cookie": f"session={SECRET}; Path=/",
            "location": f"https://app.example/cb?code={SECRET}",
        },
    )


def test_addon_logs_no_secret_bytes(tmp_path: Path, monkeypatch) -> None:
    logger = _logger(tmp_path, monkeypatch)
    with taddons.context(logger):
        logger.load(None)
        flow = _token_flow()
        logger.request(flow)
        flow.response = _token_response()
        logger.response(flow)
        logger.done()

    conn = sqlite3.connect(tmp_path / "proxy.db")
    headers, path, url, request_body = conn.execute(
        "SELECT headers, path, url, body FROM http_requests",
    ).fetchone()
    response_headers, response_body, bytes_in = conn.execute(
        "SELECT headers, body, bytes_in FROM http_responses",
    ).fetchone()
    conn.close()
    assert ["Authorization", "Bearer <redacted>"] in json.loads(headers)
    assert path == "/oauth/token?client_secret=<redacted>"
    assert url.endswith("/oauth/token?client_secret=<redacted>")
    assert request_body == b"grant_type=refresh_token&refresh_token=<redacted>"
    assert bytes_in == len(f"grant_type=refresh_token&refresh_token={REFRESH}")
    # Compressed bodies hide the secret's bytes: check what they decode to.
    assert response_body[:2] == b"\x1f\x8b"
    assert json.loads(gzip.decompress(response_body)) == {
        "access_token": "<redacted>",
        "refresh_token": "<redacted>",
    }
    assert ["set-cookie", "session=<redacted>; Path=/"] in json.loads(response_headers)
    assert ["location", "https://app.example/cb?code=<redacted>"] in json.loads(response_headers)
    blob = _db_bytes(tmp_path / "proxy.db")
    assert SECRET.encode() not in blob
    assert REFRESH.encode() not in blob


def test_forwarded_traffic_keeps_its_secrets(tmp_path: Path, monkeypatch) -> None:
    logger = _logger(tmp_path, monkeypatch)
    with taddons.context(logger):
        logger.load(None)
        flow = _token_flow()
        request = flow.request.copy()
        logger.request(flow)
        flow.response = _token_response()
        response = flow.response.copy()
        logger.response(flow)
        logger.done()

    assert flow.request.path == request.path
    assert flow.request.headers.fields == request.headers.fields
    assert flow.request.raw_content == request.raw_content
    assert flow.response.headers.fields == response.headers.fields
    assert flow.response.raw_content == response.raw_content


def test_streamed_request_body_goes_through_the_body_rule(tmp_path: Path) -> None:
    db = ProxyDB(tmp_path / "proxy.db")
    db.insert_request(_request(db, "r1", headers=_JSON, body=b""))
    body = json.dumps({"refresh_token": REFRESH}).encode()
    assert db.finish_streamed_request(
        "r1",
        body=body,
        server_ip=None,
        server_port=None,
        headers=_JSON,
    )
    db.close()
    conn = sqlite3.connect(tmp_path / "proxy.db")
    (stored,) = conn.execute("SELECT body FROM http_requests").fetchone()
    conn.close()
    assert json.loads(stored) == {"refresh_token": "<redacted>"}


# -- existing databases are scrubbed once ------------------------------------


def _request(db: ProxyDB, request_id: str, *, headers, body: bytes, path: str = "/"):
    return db.build_request(
        request_id=request_id,
        timestamp=None,
        method="POST",
        source_container_id=None,
        source_container_name=None,
        scheme="https",
        host="example.com",
        port=443,
        path=path,
        query=None,
        url=f"https://example.com{path}",
        headers=headers,
        body=body,
        client_ip=None,
        client_port=None,
        server_ip=None,
        server_port=None,
    )


def _old_database(path: Path, rows: int = 450) -> None:
    """A database as 0.6.0 left it: secrets in plain text, no proxy_meta table."""
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(db_mod._SCHEMA.split("CREATE TABLE IF NOT EXISTS proxy_meta")[0])
    for i in range(rows):
        conn.execute(
            "INSERT INTO http_requests (id, timestamp, method, path, query, url, headers, body) "
            "VALUES (?, '2026-12-01', 'POST', ?, ?, ?, ?, ?)",
            (
                f"r{i}",
                f"/token?key={SECRET}",
                f"MultiDictView[('key', '{SECRET}')]",
                f"https://example.com/token?key={SECRET}",
                json.dumps(
                    [["Authorization", f"Bearer {SECRET}"], ["Content-Type", "application/json"]],
                ),
                json.dumps({"refresh_token": REFRESH}).encode(),
            ),
        )
        conn.execute(
            "INSERT INTO http_responses (request_id, timestamp, status_code, headers, body) "
            "VALUES (?, '2026-12-01', 200, ?, ?)",
            (
                f"r{i}",
                json.dumps([["content-type", "application/json"], ["set-cookie", f"s={SECRET}"]]),
                json.dumps({"access_token": SECRET}).encode(),
            ),
        )
    conn.execute(
        "INSERT INTO http_requests (id, timestamp, method, headers) "
        "VALUES ('bad', 'x', 'GET', 'nope')",
    )
    conn.commit()
    conn.close()


def test_old_database_is_scrubbed_once_in_the_background(tmp_path: Path) -> None:
    path = tmp_path / "proxy.db"
    _old_database(path)
    db = ProxyDB(path)
    assert db.needs_scrub()
    thread = db.start_scrub()
    assert thread is not None
    thread.join(timeout=60)
    assert not db.needs_scrub()
    assert db.start_scrub() is None
    db.close()

    conn = sqlite3.connect(path)
    req = conn.execute(
        "SELECT path, query, url, headers, body FROM http_requests WHERE id = 'r0'",
    ).fetchone()
    bad = conn.execute("SELECT headers FROM http_requests WHERE id = 'bad'").fetchone()
    resp = conn.execute("SELECT headers, body FROM http_responses LIMIT 1").fetchone()
    conn.close()
    assert req[0] == "/token?key=<redacted>"
    assert req[1] == "MultiDictView[('key', '<redacted>')]"
    assert req[2] == "https://example.com/token?key=<redacted>"
    assert ["Authorization", "Bearer <redacted>"] in json.loads(req[3])
    assert json.loads(req[4]) == {"refresh_token": "<redacted>"}
    assert json.loads(bad[0]) == [["<redaction failed>", ""]]
    assert ["set-cookie", "s=<redacted>"] in json.loads(resp[0])
    assert json.loads(resp[1]) == {"access_token": "<redacted>"}
    blob = _db_bytes(path)
    assert SECRET.encode() not in blob
    assert REFRESH.encode() not in blob


def test_new_database_needs_no_scrub(tmp_path: Path) -> None:
    db = ProxyDB(tmp_path / "proxy.db")
    assert not db.needs_scrub()
    assert db.start_scrub() is None
    db.close()


def test_failed_scrub_is_retried_on_next_load(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "proxy.db"
    _old_database(path)

    def boom(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(db_mod, "scrub_database", boom)
    db = ProxyDB(path)
    thread = db.start_scrub()
    assert thread is not None
    thread.join(timeout=10)
    assert db.needs_scrub()
    db.close()

    assert scrub_database(path) > 0
    assert not ProxyDB(path).needs_scrub()


def _assert_scrubbed(path: Path) -> None:
    conn = sqlite3.connect(path)
    (left,) = conn.execute(
        "SELECT count(*) FROM http_requests WHERE headers LIKE ? OR path LIKE ?",
        (f"%{SECRET}%", f"%{SECRET}%"),
    ).fetchone()
    conn.close()
    assert left == 0


def test_addon_connection_waits_longer_and_trims_the_wal(tmp_path: Path) -> None:
    db = ProxyDB(tmp_path / "proxy.db")
    assert db._conn.execute("PRAGMA busy_timeout").fetchone()[0] >= 15000
    assert db._conn.execute("PRAGMA journal_size_limit").fetchone()[0] == 0
    db.close()


def test_scrub_waits_for_readers_without_blocking_writers(tmp_path: Path) -> None:
    path = tmp_path / "proxy.db"
    _old_database(path)
    db = ProxyDB(path)
    # Datasette in the middle of a long query: it still needs the old rows.
    reader = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM http_requests").fetchone()
    result: dict[str, int] = {}
    scrub = threading.Thread(
        target=lambda: result.update(changed=scrub_database(path, wal_wait=60, wal_poll=0.05)),
    )
    scrub.start()
    deadline = time.monotonic() + 1.5
    logged = 0
    while time.monotonic() < deadline:
        # The addon keeps logging, and doesn't wait on the scrub.
        started = time.monotonic()
        db.insert_request(_request(db, f"new{logged}", headers=[], body=b"x"))
        assert time.monotonic() - started < 1
        logged += 1
        time.sleep(0.02)
    assert scrub.is_alive()
    assert db.needs_scrub()
    reader.execute("COMMIT")
    scrub.join(timeout=60)
    assert not scrub.is_alive()
    assert result["changed"] > 0
    assert not db.needs_scrub()
    # Both connections are still open, so closing didn't checkpoint anything.
    blob = _db_bytes(path)
    assert SECRET.encode() not in blob
    assert REFRESH.encode() not in blob
    assert logged > 10
    reader.close()
    db.close()


def test_version_waits_until_the_wal_is_clean(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "proxy.db"
    _old_database(path)
    db = ProxyDB(path)
    reader = sqlite3.connect(path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM http_requests").fetchone()
    with pytest.raises(ScrubIncomplete):
        scrub_database(path, wal_wait=0.3, wal_poll=0.05)
    assert db.needs_scrub()
    _assert_scrubbed(path)
    reader.execute("COMMIT")

    examined = []
    real = db_mod._scrubbed
    monkeypatch.setattr(db_mod, "_scrubbed", lambda *args: examined.append(1) or real(*args))
    assert scrub_database(path, wal_poll=0.05) == 0
    assert examined == []
    assert not db.needs_scrub()
    assert SECRET.encode() not in _db_bytes(path)
    reader.close()
    db.close()


def test_interrupted_scrub_resumes(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "proxy.db"
    _old_database(path)
    ProxyDB(path).close()
    saves = 0
    real_save = db_mod._save_progress

    def killed_in_second_batch(*args) -> None:
        nonlocal saves
        saves += 1
        if saves == 2:
            raise RuntimeError("proxy stopped")
        real_save(*args)

    monkeypatch.setattr(db_mod, "_save_progress", killed_in_second_batch)
    with pytest.raises(RuntimeError):
        scrub_database(path, batch_rows=100)
    monkeypatch.setattr(db_mod, "_save_progress", real_save)

    examined = []
    real = db_mod._scrubbed
    monkeypatch.setattr(db_mod, "_scrubbed", lambda *args: examined.append(1) or real(*args))
    scrub_database(path, batch_rows=100, wal_poll=0.05)
    # 451 requests (one with broken headers) and 450 responses; the first 100
    # requests were done before the stop.
    assert len(examined) == 451 - 100 + 450
    _assert_scrubbed(path)
    assert not ProxyDB(path).needs_scrub()


def _trace(monkeypatch) -> list[str]:
    """Statements of every connection opened from now on."""
    statements: list[str] = []
    real_connect = sqlite3.connect

    def traced(*args, **kwargs):
        connection = real_connect(*args, **kwargs)
        connection.set_trace_callback(statements.append)
        return connection

    monkeypatch.setattr(db_mod.sqlite3, "connect", traced)
    return statements


def _updates_per_transaction(statements: list[str]) -> list[list[str]]:
    transactions: list[list[str]] = [[]]
    for sql in statements:
        if sql == "COMMIT":
            transactions.append([])
        elif sql.startswith("UPDATE"):
            transactions[-1].append(sql)
    return [updates for updates in transactions if updates]


def _insert_requests(path: Path, headers: list[list[str]], bodies: list[bytes]) -> None:
    conn = sqlite3.connect(path)
    for i, body in enumerate(bodies):
        conn.execute(
            "INSERT INTO http_requests (id, timestamp, method, headers, body) "
            "VALUES (?, 't', 'POST', ?, ?)",
            (f"r{i}", json.dumps(headers), body),
        )
    conn.commit()
    conn.close()


def test_scrub_redacts_before_it_takes_the_write_lock(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "proxy.db"
    _old_database(path, rows=50)
    ProxyDB(path).close()
    addon = sqlite3.connect(path, timeout=0, isolation_level=None)
    real = db_mod._scrubbed
    redacted = 0

    def scrubbed(*args):
        nonlocal redacted
        # The addon could write right now: the scrub holds no write lock.
        addon.execute("BEGIN IMMEDIATE")
        addon.execute("ROLLBACK")
        redacted += 1
        return real(*args)

    monkeypatch.setattr(db_mod, "_scrubbed", scrubbed)
    # 50 requests, the one with broken headers, and 50 responses.
    assert scrub_database(path, batch_rows=10, wal_poll=0.05) == 101
    assert redacted == 101
    addon.close()
    _assert_scrubbed(path)


def test_scrub_batches_by_what_bodies_decode_to(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "proxy.db"
    _old_database(path, rows=0)
    # About 1 KiB stored, 512 KiB to decode, parse and compress again.
    body = gzip.compress(json.dumps({"refresh_token": REFRESH, "pad": "x" * 512 * 1024}).encode())
    assert len(body) < 2048
    headers = [["content-type", "application/json"], ["content-encoding", "gzip"]]
    _insert_requests(path, headers, [body] * 8)
    ProxyDB(path).close()
    statements = _trace(monkeypatch)
    # Eight rows after the one with broken headers, two per batch.
    assert scrub_database(path, batch_work=1024 * 1024, wal_poll=0.05) == 9
    assert [len(updates) for updates in _updates_per_transaction(statements)] == [3, 2, 2, 2]
    assert REFRESH.encode() not in _db_bytes(path)


def test_big_rows_get_a_transaction_of_their_own(tmp_path: Path, monkeypatch, caplog) -> None:
    path = tmp_path / "proxy.db"
    _old_database(path, rows=0)
    sizes = [10, 300_000, 10, 1_500_000, 10, 4_000_000, 10]
    _insert_requests(
        path,
        [["x-api-key", SECRET], ["content-type", "application/json"]],
        [json.dumps({"messages": "x" * size}).encode() for size in sizes],
    )
    # Too big to rewrite, and nothing else in it needs redacting.
    plain_body = json.dumps({"messages": "y" * 4_000_000}).encode()
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO http_requests (id, timestamp, method, headers, body) "
        "VALUES ('plain', 't', 'POST', ?, ?)",
        (json.dumps([["content-type", "application/json"]]), plain_body),
    )
    conn.commit()
    conn.close()
    ProxyDB(path).close()
    bodies: list[int] = []
    real_body = db_mod.measured_body
    monkeypatch.setattr(
        db_mod,
        "measured_body",
        lambda body, headers: bodies.append(len(body)) or real_body(body, headers),
    )
    statements = _trace(monkeypatch)
    with caplog.at_level(logging.WARNING):
        changed = scrub_database(path, batch_bytes=1_000_000, max_body=3_000_000, wal_poll=0.05)
    assert changed == 8
    # Bodies over the limit aren't even read.
    assert max(bodies) <= redact.BODY_LIMIT
    updates = _updates_per_transaction(statements)
    # The row with broken headers and r0-r2 fit in a batch. r3, r5 and the
    # plain row are over the batch size, so each is alone and ends the batch
    # before it; the plain row needs no write.
    assert [len(batch) for batch in updates] == [4, 1, 1, 1, 1]
    assert all("headers" in sql for batch in updates for sql in batch)
    # Only r5 is over max_body: its body goes with its credential, so SQLite
    # doesn't load it to rewrite the row.
    assert ["body" in sql for batch in updates for sql in batch] == [False] * 6 + [True, False]
    conn = sqlite3.connect(path)
    rows = dict(conn.execute("SELECT id, body FROM http_requests WHERE id IN ('r5', 'plain')"))
    leaked = conn.execute(
        "SELECT count(*) FROM http_requests WHERE headers LIKE ?",
        (f"%{SECRET}%",),
    ).fetchone()[0]
    conn.close()
    assert leaked == 0
    assert rows == {"r5": db_mod._DROPPED_BODY, "plain": plain_body}
    messages = [record.getMessage() for record in caplog.records]
    assert sum("Removed the 3 MiB body of http_requests row" in m for m in messages) == 1
    unchecked = [m for m in messages if "not checked for secrets" in m]
    assert len(unchecked) == 1
    assert unchecked[0].startswith("1 logged rows")
    assert not ProxyDB(path).needs_scrub()


def test_scrub_finds_the_wal_of_a_symlinked_database(tmp_path: Path, monkeypatch) -> None:
    real_path = tmp_path / "data" / "proxy.db"
    real_path.parent.mkdir()
    _old_database(real_path)
    link = tmp_path / "proxy.db"
    link.symlink_to(real_path)
    db = ProxyDB(link)
    looked: list[tuple[Path, bytes | None]] = []
    real_header = db_mod._wal_header

    def wal_header(path: Path) -> bytes | None:
        header = real_header(path)
        looked.append((path, header))
        return header

    monkeypatch.setattr(db_mod, "_wal_header", wal_header)
    scrub_database(link, wal_poll=0.05)
    assert looked
    assert all(path == real_path and header is not None for path, header in looked)
    db.close()


@pytest.mark.parametrize("separator", [" :", "\n  :", "\t:"])
def test_keys_with_space_before_the_colon_are_redacted(separator: str) -> None:
    body = ('{"access_token"' + separator + ' "sekrit", "expires_in": 3600}').encode()

    redacted = redact.redact_body(body, [("Content-Type", "application/json")])

    assert b"sekrit" not in redacted
