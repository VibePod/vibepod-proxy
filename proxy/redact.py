"""Remove credentials from what the proxy writes to its database.

The proxy decrypts every request an agent makes, so without this the log would
hold API keys, OAuth tokens and session cookies in plain text. Redaction runs on
the values that are stored, never on the traffic itself: upstream servers still
receive the original request.

Only structured places are redacted: header values, query parameters, and keys
of JSON or form bodies. Free text is never rewritten, since LLM conversations
mention words like "password" all the time.
"""

from __future__ import annotations

import ast
import gzip
import io
import json
import re
import zlib
from collections.abc import Callable, Iterable
from urllib.parse import quote, unquote_plus

REDACTED = "<redacted>"
FAILED = "<redaction failed>"

# Bump when the rules change so existing databases are scrubbed again.
REDACTION_VERSION = 1

# Bodies above this size (encoded and decoded) are stored as they are: OAuth
# token exchanges are tiny, and LLM conversations are the big bodies.
BODY_LIMIT = 1024 * 1024

# Before 1.2, brotli can't cap what one call returns. Fed one byte per call, the
# decoder finishes at most one meta-block, so a call returns at most 16 MiB, the
# format's largest meta-block. That is slow, so bigger Brotli bodies aren't
# decoded at all with an older brotli.
BROTLI_STEP_LIMIT = 64 * 1024

# RFC 9659: HTTP decoders need no Zstandard window over 8 MiB.
_ZSTD_MAX_WINDOW = 8 * 1024 * 1024

# Compressed input is fed in pieces that grow from the first size to the
# second; see _inflate.
_FEED_FIRST = 64
_FEED_MAX = 64 * 1024


# -- names -----------------------------------------------------------------


# ASCII only, like the bytes the body check in _may_have_secret_keys looks at.
_NAME_SPACE = " \t\n\r\x0b\x0c"
_NAME_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
    "_-",
)


def _normalize(name: str) -> str:
    """Compare names without case, "_" or "-": access_token, accessToken and
    access-token are one name."""
    return name.strip(_NAME_SPACE).translate(_NAME_TABLE)


# A body key or query parameter whose name ends in one of these words holds a
# secret, and so does one named exactly like one of the second list.
_SECRET_SUFFIX_WORDS = (
    ("token",),
    ("secret",),
    ("password",),
    ("passwd",),
    ("passphrase",),
    ("password", "confirmation"),
    ("authorization",),
    ("cookie",),
    ("api", "key"),
    ("verifier",),
    ("assertion",),
    ("credential",),
    ("private", "key"),
    ("secret", "key"),
    ("secret", "access", "key"),
)
_SECRET_NAME_WORDS = (("raw", "key"), ("device", "code"), ("auth",), ("jwt",))
_SECRET_SUFFIXES = tuple("".join(words) for words in _SECRET_SUFFIX_WORDS)
_SECRET_NAMES = frozenset("".join(words) for words in _SECRET_NAME_WORDS)
# "token" alone is only a secret next to an expiry (Copilot's token exchange,
# AWS container credentials) or a token_type_hint (OAuth revocation and
# introspection); elsewhere it is ordinary data such as a logprobs entry.
_TOKEN_NEIGHBOURS = frozenset(
    {"expiresat", "expiresin", "expiration", "expiry", "expires", "tokentypehint"},
)
# Query strings also carry short names and request signatures.
_SECRET_QUERY_NAMES = frozenset({"key", "code", "sig", "token"})


def _is_secret(normalized: str) -> bool:
    # Plural counters such as max_tokens or input_tokens don't end in "token".
    if normalized == "token":
        return False
    return normalized in _SECRET_NAMES or normalized.endswith(_SECRET_SUFFIXES)


def is_secret_name(name: str) -> bool:
    """Whether a body key holds a secret wherever it appears."""
    return _is_secret(_normalize(name))


def _is_secret_query_name(name: str) -> bool:
    normalized = _normalize(unquote_plus(name))
    return (
        normalized in _SECRET_QUERY_NAMES
        or normalized.endswith("signature")
        or _is_secret(normalized)
    )


# -- headers ---------------------------------------------------------------

# Challenges name a scheme; they carry no credential.
_CHALLENGE_HEADERS = frozenset({"www-authenticate", "proxy-authenticate"})
_SECRET_HEADER_WORDS = (
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "jwt",
    "assertion",
    "credential",
    "cookie",
)
_URL_HEADERS = frozenset({"location", "content-location", "referer"})


def is_sensitive_header(name: str) -> bool:
    lowered = name.strip().lower()
    if not lowered or lowered.startswith(":") or lowered in _CHALLENGE_HEADERS:
        # HTTP/2 pseudo headers (:authority, :path) are routing data.
        return False
    if "auth" in lowered or lowered.endswith(("-key", "_key")):
        return True
    parts = lowered.replace("_", "-").split("-")
    if any(part.endswith(_SECRET_HEADER_WORDS) for part in parts):
        return True
    return any(a == "api" and b == "key" for a, b in zip(parts, parts[1:], strict=False))


def _redact_cookie(value: str) -> str:
    pairs = []
    for pair in value.split(";"):
        name, sep, _ = pair.partition("=")
        if sep:
            pairs.append(f"{name}={REDACTED}")
        elif pair.strip():
            # A cookie without a name is all value.
            pairs.append(pair[: len(pair) - len(pair.lstrip())] + REDACTED)
        else:
            pairs.append(pair)
    return ";".join(pairs)


def _redact_set_cookie(value: str) -> str:
    first, sep, attributes = value.partition(";")
    name, eq, _ = first.partition("=")
    return f"{name}{eq}{REDACTED}{sep}{attributes}" if eq else REDACTED


def redact_header_value(name: str, value: str) -> str:
    lowered = name.strip().lower()
    if lowered.endswith("authorization"):
        scheme, space, _ = value.strip().partition(" ")
        return f"{scheme} {REDACTED}" if space else REDACTED
    if lowered == "cookie":
        return _redact_cookie(value)
    if lowered == "set-cookie":
        return _redact_set_cookie(value)
    return REDACTED


# Kubernetes takes a bearer token as base64url.bearer.authorization.k8s.io.<token>.
_BEARER_PROTOCOL = "base64url.bearer.authorization.k8s.io."


def _redact_websocket_protocols(value: str) -> str:
    """Browsers can't set headers on a WebSocket, so some APIs take the key as
    a subprotocol, e.g. OpenAI's ``openai-insecure-api-key.<key>``."""
    entries = [entry.strip() for entry in value.split(",")]
    redacted = []
    for entry in entries:
        name, dot, _ = entry.partition(".")
        if entry.lower().startswith(_BEARER_PROTOCOL):
            redacted.append(entry[: len(_BEARER_PROTOCOL)] + REDACTED)
        elif dot and is_secret_name(name):
            redacted.append(f"{name}.{REDACTED}")
        else:
            redacted.append(entry)
    return ", ".join(redacted) if redacted != entries else value


def redact_headers(headers: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    redacted = []
    for name, value in headers:
        lowered = name.strip().lower()
        if is_sensitive_header(name):
            value = redact_header_value(name, value)
        elif lowered in _URL_HEADERS:
            value = redact_url(value) or value
        elif lowered == "sec-websocket-protocol":
            value = _redact_websocket_protocols(value)
        redacted.append((name, value))
    return redacted


def header_value(headers: Iterable[tuple[str, str]], wanted: str) -> str | None:
    """Return the last value of a header, case-insensitively."""
    found = None
    for name, value in headers:
        if name.lower() == wanted:
            found = value
    return found


# -- query strings ---------------------------------------------------------


def _redact_pairs_string(query: str, is_secret: Callable[[str], bool]) -> str:
    """Redact values in an ``a=1&b=2`` string, keeping everything else as sent."""
    parts = []
    for part in query.split("&"):
        name, sep, _ = part.partition("=")
        if sep and is_secret(name):
            parts.append(f"{name}={REDACTED}")
        else:
            parts.append(part)
    return "&".join(parts)


def _redact_userinfo(url: str) -> str:
    """Redact the password in ``scheme://user:password@host``, in a protocol-relative
    ``//user:password@host`` and in URLs nested in another one."""
    starts = [2] if url.startswith("//") else []
    found = url.find("://")
    while found >= 0:
        starts.append(found + 3)
        found = url.find("://", found + 3)
    # From the right, so the starts on the left stay where they are.
    for start in reversed(starts):
        ends = [index for index in (url.find(sep, start) for sep in "/?#") if index >= 0]
        end = min(ends, default=len(url))
        userinfo, at, host = url[start:end].rpartition("@")
        user, colon, _ = userinfo.partition(":")
        if at and colon:
            url = f"{url[:start]}{user}:{REDACTED}@{host}{url[end:]}"
    return url


#: How deep URLs inside query values are followed (``next=`` holding a URL that
#: holds another, or one percent-encoded twice); a value deeper still is redacted.
_NESTED_URL_DEPTH = 6
#: Left as they are when a decoded inner URL is encoded again. The inner query's
#: ``?``, ``=`` and ``&`` stay encoded, so redacting the stored URL again sees the
#: same pairs, and so do ``+`` (a space once form-decoded), ``#``, whitespace and
#: ``%``, which would change or end the outer value.
_NESTED_URL_SAFE = "/:@!$'()*,;[]<>"


def _redact_url_pairs(pairs: str, depth: int) -> str:
    """Redact the ``name=value`` pairs of a URL's query or fragment.

    A ``?`` in a name ends a hash route (``#/cb?code=...``), so the part after it
    is a name too. A secret value is redacted whole, ``?`` and all. Any other
    value can hold a URL of its own (``next=...``), as sent or percent-encoded,
    which gets the same rules.
    """
    parts = []
    for part in pairs.split("&"):
        name, sep, value = part.partition("=")
        key = name.rpartition("?")[2]
        if not sep:
            parts.append(part)
        elif _is_secret_query_name(name) or (key != name and _is_secret_query_name(key)):
            parts.append(f"{name}={REDACTED}")
        else:
            parts.append(f"{name}={_redact_inner_url(value, depth)}")
    return "&".join(parts)


def _redact_inner_url(value: str, depth: int) -> str:
    """A value that is no secret by its name, with any URL in it redacted.

    The value is redacted as sent, then once more percent-decoded (as a server
    form-decodes it), since it can mix both. Only a value that changed is
    encoded again.
    """
    if depth >= _NESTED_URL_DEPTH:
        return REDACTED
    redacted = _redact_url(value, depth + 1)
    if "%" not in redacted:
        return redacted
    # Decoded on its own, so the outer URL's encoded delimiters keep their meaning.
    decoded = unquote_plus(redacted)
    if decoded == redacted:
        return redacted
    inner = _redact_inner_url(decoded, depth + 1)
    return redacted if inner == decoded else quote(inner, safe=_NESTED_URL_SAFE)


def _redact_url(value: str, depth: int) -> str:
    value = _redact_userinfo(value)
    rest, hash_sep, fragment = value.partition("#")
    base, query_sep, query = rest.partition("?")
    if query_sep:
        query = _redact_url_pairs(query, depth)
    if hash_sep:
        fragment = _redact_url_pairs(fragment, depth)
    return f"{base}{query_sep}{query}{hash_sep}{fragment}"


def redact_url(value: str | None) -> str | None:
    """Redact sensitive parameters in a URL or a path with a query.

    The fragment gets the query rules too: OAuth's implicit flow returns
    ``#access_token=...`` there, also after a ``?`` in a hash route.
    """
    if not value:
        return value
    return _redact_url(value, 0)


_QUERY_REPR_PREFIX = "MultiDictView["


def redact_query_column(value: str | None) -> str | None:
    """Redact the stored ``query`` column.

    The addon stores either a raw query string or mitmproxy's text form of the
    parsed query, ``MultiDictView[('key', 'value'), ...]``.
    """
    if not value:
        return value
    if value.startswith(_QUERY_REPR_PREFIX) and value.endswith("]"):
        fields = ast.literal_eval("[" + value[len(_QUERY_REPR_PREFIX) : -1] + "]")
        redacted = []
        for name, val in fields:
            if _is_secret_query_name(str(name)):
                val = REDACTED
            elif isinstance(val, str):
                val = _redact_inner_url(val, 0)
            redacted.append((name, val))
        return _QUERY_REPR_PREFIX + ", ".join(repr(field) for field in redacted) + "]"
    return _redact_url_pairs(value, 0)


# -- decoding --------------------------------------------------------------


class _TooBig(Exception):
    """The decoded body is over BODY_LIMIT."""


class _Undecodable(Exception):
    """The body can't be decoded (unknown encoding, corrupt or cut off)."""


def _content_encodings(headers: Iterable[tuple[str, str]]) -> list[str]:
    """Every Content-Encoding, in the order they were applied."""
    encodings = []
    for name, value in headers:
        if name.strip().lower() == "content-encoding":
            encodings.extend(part.strip().lower() for part in value.split(","))
    return [encoding for encoding in encodings if encoding not in ("", "identity")]


_NOT_NUL = re.compile(rb"[^\0]")


def _inflate(data: bytes, wbits: int, *, members: bool) -> bytes:
    """Undo gzip (every member) or deflate, giving up past BODY_LIMIT.

    A decompressor copies the input left after its stream ends, so each one
    gets pieces that start small: a body of many tiny gzip members then costs
    linear time, not quadratic. gzip may end in NUL padding, as Python's gzip
    module allows.
    """
    out = bytearray()
    view = memoryview(data)
    pos = 0
    while True:
        decompressor = zlib.decompressobj(wbits)
        step = _FEED_FIRST
        while not decompressor.eof:
            if pos >= len(data):
                raise _Undecodable  # cut off
            piece = view[pos : pos + step]
            try:
                out += decompressor.decompress(piece, BODY_LIMIT + 1 - len(out))
            except zlib.error as error:
                raise _Undecodable from error
            if len(out) > BODY_LIMIT or decompressor.unconsumed_tail:
                raise _TooBig
            pos += len(piece) - len(decompressor.unused_data)
            step = min(step * 2, _FEED_MAX)
        if not members:
            if pos < len(data):
                raise _Undecodable
            return bytes(out)
        padding = _NOT_NUL.search(data, pos)
        if padding is None:
            return bytes(out)
        pos = padding.start()


def _unzstd(data: bytes) -> bytes:
    import zstandard

    chunks: list[bytes] = []
    size = 0
    try:
        decompressor = zstandard.ZstdDecompressor(max_window_size=_ZSTD_MAX_WINDOW)
        with decompressor.stream_reader(io.BytesIO(data), read_across_frames=True) as reader:
            while chunk := reader.read(BODY_LIMIT + 1 - size):
                size += len(chunk)
                if size > BODY_LIMIT:
                    raise _TooBig
                chunks.append(chunk)
        # The reader stops quietly inside a frame that is cut off. Its output
        # was small, so decoding again frame by frame to see each one end is
        # cheap; pieces keep the input left after each frame small.
        pos = 0
        while pos < len(data):
            frame = decompressor.decompressobj()
            step = _FEED_FIRST
            while not frame.eof:
                if pos >= len(data):
                    raise _Undecodable
                piece = data[pos : pos + step]
                frame.decompress(piece)
                pos += len(piece) - len(frame.unused_data)
                step = min(step * 2, _FEED_MAX)
    except zstandard.ZstdError as error:
        raise _Undecodable from error
    return b"".join(chunks)


def _unbrotli(data: bytes) -> bytes:
    import brotli

    decompressor = brotli.Decompressor()
    try:
        if hasattr(decompressor, "can_accept_more_data"):
            # brotli >= 1.2 stops a call once its output reaches the limit.
            out = decompressor.process(data, output_buffer_limit=BODY_LIMIT + 1)
            if len(out) > BODY_LIMIT or not decompressor.can_accept_more_data():
                raise _TooBig
        else:
            if len(data) > BROTLI_STEP_LIMIT:
                raise _Undecodable
            chunks = []
            size = 0
            for index in range(len(data)):
                chunk = decompressor.process(data[index : index + 1])
                size += len(chunk)
                if size > BODY_LIMIT:
                    raise _TooBig
                chunks.append(chunk)
            out = b"".join(chunks)
    except brotli.error as error:
        raise _Undecodable from error
    if not decompressor.is_finished():
        raise _Undecodable
    return out


def _decode_layer(data: bytes, encoding: str) -> bytes:
    if encoding in ("gzip", "x-gzip"):
        return _inflate(data, 47, members=True)
    if encoding == "deflate":
        try:
            return _inflate(data, 15, members=False)
        except _Undecodable:
            # Some servers send raw deflate without the zlib header.
            return _inflate(data, -15, members=False)
    if encoding == "zstd":
        return _unzstd(data)
    if encoding == "br":
        return _unbrotli(data)
    raise _Undecodable(encoding)


def _decode(body: bytes, encodings: list[str]) -> bytes:
    for encoding in reversed(encodings):
        body = _decode_layer(body, encoding)
    return body


def _encode_layer(data: bytes, encoding: str) -> bytes:
    """Compress a redacted body for storage.

    Low levels: this runs on mitmproxy's event loop, Brotli's default quality
    takes about a second for 500 KiB, and nothing reads these bodies often.
    """
    if encoding in ("gzip", "x-gzip"):
        return gzip.compress(data, compresslevel=6, mtime=0)
    if encoding == "deflate":
        return zlib.compress(data, 6)
    if encoding == "zstd":
        import zstandard

        return zstandard.ZstdCompressor(level=3).compress(data)
    if encoding == "br":
        import brotli

        return brotli.compress(data, quality=4)
    raise ValueError(encoding)


def _encode(data: bytes, encodings: list[str]) -> bytes:
    for encoding in encodings:
        data = _encode_layer(data, encoding)
    return data


# -- bodies ----------------------------------------------------------------


def _key_needles() -> tuple[tuple[bytes, tuple[bytes, ...] | None], ...]:
    """What a secret JSON key looks like in a body squashed like a name, by last word.

    A key ends in '":'. The last word alone settles single-word suffixes;
    "key" and "code" end too many ordinary keys (prompt_cache_key), so those
    names are looked up in full.
    """
    groups: dict[str, set[str] | None] = {}
    for words in _SECRET_SUFFIX_WORDS:
        if len(words) == 1:
            groups[words[0]] = None
        elif (names := groups.setdefault(words[-1], set())) is not None:
            names.add("".join(words))
    for words in _SECRET_NAME_WORDS:
        if (names := groups.setdefault(words[-1], set())) is not None:
            names.add('"' + "".join(words))
    return tuple(
        (
            f'{tail}":'.encode(),
            None if names is None else tuple(f'{name}":'.encode() for name in sorted(names)),
        )
        for tail, names in groups.items()
    )


_KEY_NEEDLES = _key_needles()
# What _normalize takes out of a name, taken out of the whole body. Spaces go
# too, so '"token" :' is found as well.
_SQUASHED = (_NAME_SPACE + "_-").encode()
# A key can spell a letter, "_", "-" or a space as a \u escape. Encoders only
# escape control and non-ASCII characters (Go also <, > and &), so such a body
# is parsed rather than searched.
_ESCAPED_NAME_CHAR = re.compile(rb"\\u00(?:2[0d]|[46][1-9a-f]|[57][0-9a]|5f)")
# The other characters _normalize strips, as encoders write them: "\n",
# "\u000b". Escaped backslashes are set aside first, so in "\\token" (the key
# \token) no "\t" is seen.
_ESCAPED_SPACE = (b"\\t", b"\\n", b"\\r", b"\\f")
_ESCAPED_SPACE_U = tuple(f"\\u000{char}".encode() for char in "9abcd")


def _drop_escaped_space(squashed: bytes) -> bytes:
    squashed = squashed.replace(b"\\\\", b"\0")
    for escape in _ESCAPED_SPACE:
        squashed = squashed.replace(escape, b"")
    if b"\\u000" in squashed:
        for escape in _ESCAPED_SPACE_U:
            squashed = squashed.replace(escape, b"")
    return squashed


def _may_have_secret_keys(lowered: bytes) -> bool:
    """Cheap check before parsing: LLM requests are big and rarely hold a secret key.

    It finds every key that is_secret_name accepts, whatever its separators.
    """
    if _ESCAPED_NAME_CHAR.search(lowered):
        return True
    squashed = lowered.translate(None, _SQUASHED)
    if b"\\" in squashed:
        squashed = _drop_escaped_space(squashed)
    for tail, names in _KEY_NEEDLES:
        if tail in squashed and (names is None or any(name in squashed for name in names)):
            return True
    return False


# Under these keys a JSON Schema maps property names to schemas: a tool's
# input_schema with a "password" property describes data, it holds none.
_SCHEMA_CONTAINERS = frozenset({"properties", "patternproperties", "definitions", "$defs"})
_JSON_TYPES = frozenset({"string", "number", "integer", "boolean", "object", "array", "null"})
_SCHEMA_KEYWORDS = frozenset(
    {"$ref", "anyOf", "oneOf", "allOf", "enum", "const", "items", "properties"},
)


def _is_schema(value: dict) -> bool:
    """Whether a property's value reads as a JSON Schema rather than data."""
    kind = value.get("type")
    kinds = kind if isinstance(kind, list) else [kind]
    if kinds and all(isinstance(item, str) and item.lower() in _JSON_TYPES for item in kinds):
        return True
    return not _SCHEMA_KEYWORDS.isdisjoint(value)


def _is_secret_value(value: object) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, int | float) or (
        isinstance(value, str) and value not in ("", REDACTED)
    )


def _redact_everything(value: dict | list) -> bool:
    """Redact every value below a secret key, e.g. AWS credentials in a dict."""
    changed = False
    items = list(value.items()) if isinstance(value, dict) else list(enumerate(value))
    for key, item in items:
        if _is_secret_value(item):
            value[key] = REDACTED
            changed = True
        elif isinstance(item, dict | list) and _redact_everything(item):
            changed = True
    return changed


def _redact_json(value: object, *, schema_names: bool = False) -> bool:
    """Redact secret keys in place; return whether anything changed.

    *schema_names*: the dict's keys are a schema's property names.
    """
    if isinstance(value, list):
        changed = False
        for item in value:
            if _redact_json(item):
                changed = True
        return changed
    if not isinstance(value, dict):
        return False
    names = {key: _normalize(str(key)) for key in value}
    token_is_secret = not _TOKEN_NEIGHBOURS.isdisjoint(names.values())
    changed = False
    for key, name in names.items():
        item = value[key]
        secret = _is_secret(name) or (name == "token" and token_is_secret)
        if isinstance(item, dict):
            if secret and not (schema_names and _is_schema(item)):
                item_changed = _redact_everything(item)
            else:
                item_changed = _redact_json(item, schema_names=name in _SCHEMA_CONTAINERS)
        elif isinstance(item, list):
            item_changed = _redact_everything(item) if secret else _redact_json(item)
        elif secret and _is_secret_value(item):
            value[key] = REDACTED
            item_changed = True
        else:
            item_changed = False
        changed = changed or item_changed
    return changed


def _redact_form(text: str) -> str:
    names = {_normalize(unquote_plus(part.partition("=")[0])) for part in text.split("&")}
    token_is_secret = "token" in names and not _TOKEN_NEIGHBOURS.isdisjoint(names)

    def is_secret(raw: str) -> bool:
        name = _normalize(unquote_plus(raw))
        return _is_secret(name) or (token_is_secret and name == "token")

    return _redact_pairs_string(text, is_secret)


def _media_type(content_type: str | None) -> str:
    return (content_type or "").split(";", 1)[0].strip().lower()


# Streaming RPC bodies: messages, each behind a flags byte and a 4-byte length.
_ENVELOPE_TYPES = frozenset(
    {"application/connect+json", "application/grpc+json", "application/grpc-web+json"},
)
_ENVELOPE_COMPRESSED = 0x01
# Connect's end-of-stream message and gRPC-Web's trailers carry no request data.
_ENVELOPE_TRAILERS = 0x02 | 0x80


def _body_kind(media_type: str) -> str | None:
    if media_type in _ENVELOPE_TYPES:
        return "envelope"
    if media_type == "application/json" or media_type.endswith("+json"):
        return "json"
    if media_type == "application/x-www-form-urlencoded":
        return "form"
    if media_type in ("", "text/plain"):
        # Sent without a type, or as text/plain to skip a CORS preflight.
        return "sniff"
    return None


def _redact_json_document(document: bytes) -> bytes | None:
    """The document with its secrets redacted; None if it holds none.

    Raises ValueError if it isn't JSON.
    """
    if not _may_have_secret_keys(document.lower()):
        return None
    duplicates = False

    def unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
        nonlocal duplicates
        members = dict(pairs)
        duplicates = duplicates or len(members) < len(pairs)
        return members

    parsed = json.loads(document, object_pairs_hook=unique_members)
    # A repeated member name keeps only its last value, so the earlier ones were
    # never checked: the document is written again from what was.
    if not _redact_json(parsed) and not duplicates:
        return None
    # ASCII output: a lone surrogate (cut-off emoji) is written escaped.
    return json.dumps(parsed, separators=(",", ":")).encode("ascii")


def _redact_envelopes(data: bytes) -> bytes | None:
    """Redact each JSON message of a Connect or gRPC stream; None if none changed.

    Raises _Undecodable for a message that is cut off, compressed or not JSON:
    it can't be checked.
    """
    check = _may_have_secret_keys(data.lower())
    messages = []
    changed = False
    pos = 0
    while pos < len(data):
        end = pos + 5 + int.from_bytes(data[pos + 1 : pos + 5], "big")
        if pos + 5 > len(data) or end > len(data):
            raise _Undecodable
        flags, message = data[pos], data[pos + 5 : end]
        if flags & _ENVELOPE_TRAILERS:
            pass
        elif flags & _ENVELOPE_COMPRESSED:
            raise _Undecodable
        elif check:
            try:
                redacted = _redact_json_document(message)
            except ValueError as error:
                raise _Undecodable from error
            if redacted is not None:
                message = redacted
                changed = True
        messages.append(bytes([flags]) + len(message).to_bytes(4, "big") + message)
        pos = end
    return b"".join(messages) if changed else None


_BOM = b"\xef\xbb\xbf"


def _redact_body(body: bytes, headers: list[tuple[str, str]]) -> tuple[bytes, int]:
    """The body to store, and how many bytes redaction looked at (see measured_body)."""
    # The type decides first: other bodies are never decompressed.
    kind = _body_kind(_media_type(header_value(headers, "content-type")))
    if kind is None:
        return body, 0
    encodings = _content_encodings(headers)
    try:
        decoded = _decode(body, encodings)
    except _TooBig:
        return body, BODY_LIMIT
    except _Undecodable:
        return (body if kind == "sniff" else FAILED.encode()), len(body)
    work = len(body) + len(decoded)
    sniffed = kind == "sniff"
    if sniffed:
        if decoded.removeprefix(_BOM).lstrip()[:1] not in (b"{", b"["):
            return body, work
        kind = "json"
    if kind == "envelope":
        try:
            data = _redact_envelopes(decoded)
        except _Undecodable:
            return FAILED.encode(), work
    elif kind == "json":
        try:
            data = _redact_json_document(decoded)
        except ValueError:
            # Only a body that may hold a secret key is parsed. Declared JSON
            # that doesn't parse (corrupt or cut off) can't be checked; a sniffed
            # body may be text that only starts like JSON.
            return (body if sniffed else FAILED.encode()), work
    else:
        try:
            text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            return body, work
        redacted = _redact_form(text)
        data = None if redacted == text else redacted.encode("utf-8")
    if data is None:
        return body, work
    try:
        return _encode(data, encodings), work
    except Exception:
        # Better a plain body than the secret: Datasette reads both.
        return data, work


def redact_body(body: bytes | None, headers: Iterable[tuple[str, str]]) -> bytes | None:
    """Redact credentials in a JSON or form body; anything else is returned as is.

    A JSON or form body that can't be decoded is stored as FAILED: it can't be
    checked. So is a body declared JSON that looks like it holds a secret key
    but doesn't parse. Bodies over BODY_LIMIT, encoded or decoded, are stored as
    they are.
    """
    if not body or len(body) > BODY_LIMIT:
        return body
    return _redact_body(body, list(headers))[0]


# -- safe wrappers used by the database layer ------------------------------


def safe_headers(headers: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    headers = list(headers)
    try:
        return redact_headers(headers)
    except Exception:
        return [(FAILED, "")]


def safe_text(redactor: Callable[[str | None], str | None], value: str | None) -> str | None:
    try:
        return redactor(value)
    except Exception:
        return FAILED if value else value


def measured_body(
    body: bytes | None,
    headers: Iterable[tuple[str, str]],
) -> tuple[bytes | None, int]:
    """safe_body, and how many bytes redaction looked at: the body and what it
    decoded to. Decoding, parsing and re-encoding cost about that much."""
    if not body or len(body) > BODY_LIMIT:
        return body, 0
    headers = list(headers)
    try:
        return _redact_body(body, headers)
    except Exception:
        return FAILED.encode(), len(body)


def safe_body(body: bytes | None, headers: Iterable[tuple[str, str]]) -> bytes | None:
    return measured_body(body, headers)[0]
