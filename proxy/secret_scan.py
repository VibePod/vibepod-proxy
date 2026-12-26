"""Outbound secret scan: refuse requests that carry a known credential to the wrong host.

A credential in a request is expected when it goes to its own provider, such as an
Anthropic key to api.anthropic.com. The same key on its way to any other host is how an
agent, or a prompt injected into one, would leak it. `find_secret` looks at the URL and the
headers (Basic credentials decoded) for common key formats, and names the first one it
finds going somewhere else. Private keys are never expected.

Bodies are scanned too, except for the hosts in TRUSTED_BODY_HOSTS: model providers and
the services the rules name receive file contents by design, and a key that sits in a
file the agent read, such as a test fixture, must not stop every model call.

Settings, from the environment:
- PROXY_SECRET_SCAN: `off` turns the scan off, `headers` skips bodies (default: on).
- PROXY_SECRET_SCAN_MAX_BYTES: how much of a body is scanned (default: 1 MiB).
- PROXY_SECRET_SCAN_TRUSTED_HOSTS: more hosts whose bodies are not scanned, comma-separated,
  such as a model provider of your own (`*.` covers subdomains).
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass

DEFAULT_MAX_BYTES = 1024 * 1024


@dataclass(frozen=True)
class SecretRule:
    """A credential format and the hosts it belongs to (`*.` covers subdomains)."""

    name: str
    pattern: re.Pattern[str]
    hosts: tuple[str, ...]


RULES: tuple[SecretRule, ...] = (
    SecretRule(
        "private-key",
        re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
        (),
    ),
    SecretRule(
        "anthropic-key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
        ("*.anthropic.com", "*.claude.ai", "*.claude.com"),
    ),
    SecretRule(
        "openai-key",
        re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"),
        ("openai.com", "*.openai.com", "chatgpt.com", "*.chatgpt.com"),
    ),
    SecretRule(
        "openrouter-key",
        re.compile(r"\bsk-or-v1-[A-Za-z0-9]{32,}"),
        ("openrouter.ai", "*.openrouter.ai"),
    ),
    SecretRule(
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
        ("*.github.com", "*.githubusercontent.com", "*.githubcopilot.com", "ghcr.io"),
    ),
    SecretRule(
        "aws-access-key",
        re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        ("amazonaws.com", "*.amazonaws.com", "*.aws.amazon.com"),
    ),
    SecretRule(
        "google-api-key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
        ("googleapis.com", "*.googleapis.com", "*.google.com"),
    ),
    SecretRule(
        "slack-token",
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
        ("slack.com", "*.slack.com"),
    ),
    SecretRule(
        "stripe-key",
        re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}"),
        ("stripe.com", "*.stripe.com"),
    ),
    SecretRule(
        "npm-token",
        re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        ("npmjs.org", "*.npmjs.org", "npmjs.com", "*.npmjs.com"),
    ),
    SecretRule(
        "huggingface-token",
        re.compile(r"\bhf_[A-Za-z0-9]{34,}"),
        ("huggingface.co", "*.huggingface.co", "hf.co", "*.hf.co"),
    ),
)


# Model providers, and the machine itself, get the workspace's contents by design.
MODEL_HOSTS: tuple[str, ...] = (
    "*.githubcopilot.com",
    "*.mistral.ai",
    "*.deepseek.com",
    "*.x.ai",
    "*.groq.com",
    "*.together.xyz",
    "*.together.ai",
    "*.fireworks.ai",
    "*.cerebras.ai",
    "*.perplexity.ai",
    "*.cohere.com",
    "*.cohere.ai",
    "*.cursor.sh",
    "*.cursor.com",
    "*.augmentcode.com",
    "*.aliyuncs.com",
    "*.moonshot.ai",
    "*.moonshot.cn",
    "*.z.ai",
    "*.bigmodel.cn",
    "*.minimax.io",
    "*.minimaxi.com",
    "*.ollama.com",
    "*.ampcode.com",
    "*.jetbrains.ai",
    "*.warp.dev",
    "*.codebuff.com",
    "host.docker.internal",
    "localhost",
    "127.0.0.1",
)


def _trusted_body_hosts() -> tuple[str, ...]:
    extra = tuple(
        item.strip().lower()
        for item in os.environ.get("PROXY_SECRET_SCAN_TRUSTED_HOSTS", "").split(",")
        if item.strip()
    )
    own = tuple(pattern for rule in RULES for pattern in rule.hosts)
    return own + MODEL_HOSTS + extra


def scan_mode() -> str:
    """`on`, `headers` (no bodies) or `off`."""
    raw = os.environ.get("PROXY_SECRET_SCAN", "on").strip().lower()
    if raw in {"off", "false", "no", "0"}:
        return "off"
    return "headers" if raw == "headers" else "on"


def scan_enabled() -> bool:
    return scan_mode() != "off"


def max_scan_bytes() -> int:
    raw = os.environ.get("PROXY_SECRET_SCAN_MAX_BYTES", "")
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_BYTES
    return value if value >= 0 else DEFAULT_MAX_BYTES


def _host_matches(pattern: str, host: str) -> bool:
    if pattern.startswith("*."):
        # Subdomains and the apex, as a provider's own host is often both.
        return host.endswith(pattern[1:]) or host == pattern[2:]
    return host == pattern


def _basic_credentials(value: str) -> str | None:
    """The decoded user:password of a `Basic` authorization value."""
    parts = value.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None
    try:
        return base64.b64decode(parts[1], validate=True).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return None


def _texts(
    url: str,
    headers: Iterable[tuple[str, str]],
    body: bytes | None,
    limit: int,
) -> Iterable[str]:
    yield url
    for name, value in headers:
        yield value
        if name.lower() == "authorization":
            decoded = _basic_credentials(value)
            if decoded:
                yield decoded
    if body:
        # latin-1 maps every byte to one character, so the patterns see the raw bytes.
        yield body[:limit].decode("latin-1")


def find_secret(
    host: str | None,
    url: str,
    headers: Iterable[tuple[str, str]],
    body: bytes | None,
) -> str | None:
    """The name of the first credential format in the request that doesn't belong to
    `host`, or None. Returns None when the scan is off."""
    mode = scan_mode()
    if mode == "off":
        return None
    target = (host or "").lower().rstrip(".")
    scan_body = mode == "on" and not any(
        _host_matches(pattern, target) for pattern in _trusted_body_hosts()
    )
    texts = list(_texts(url, headers, body if scan_body else None, max_scan_bytes()))
    for rule in RULES:
        if any(_host_matches(pattern, target) for pattern in rule.hosts):
            continue
        if any(rule.pattern.search(text) for text in texts):
            return rule.name
    return None
