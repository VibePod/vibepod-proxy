# VibePod Proxy

HTTP(S) proxy container for capturing outbound traffic and logging to SQLite.

When used with VibePod CLI, requests are attributed to the originating container.

## Environment

- `PROXY_DB_PATH` (default `/data/proxy.db`)
- `PROXY_CONF_DIR` (default `/data/mitmproxy`)

## Usage

Build and run with a bind mount to `/data` so the database and CA certs persist.

## Container Attribution

The proxy resolves source containers via a shared `containers.json` file on the `/data` volume.
VibePod CLI writes this file after starting each agent container; the proxy addon reads it
(with mtime-based caching) to populate `source_container_id` and `source_container_name` in
`http_requests`.

File format (`/data/containers.json`):
```json
{
  "172.18.0.3": {
    "container_id": "abc123...",
    "container_name": "vibepod-claude-1a2b3c",
    "agent": "claude",
    "started_at": "2026-02-23T..."
  }
}
```

## Filtering (opt-in)

The proxy reads `/data/filter.json` (hot-reloaded on change, written by
VibePod CLI — `vp proxy filter …`):

```json
{
  "mode": "open",
  "allow": ["api.anthropic.com", "*.github.com"],
  "deny": ["example.com"]
}
```

- `mode: open` (default) — no filtering; everything passes and is logged.
- `mode: allow` — only hosts matching the `allow` list pass.
- `mode: deny` — everything passes except hosts matching the `deny` list.

Patterns: `example.com` matches that host exactly; `*.example.com` matches
subdomains (not the apex). Matching is case-insensitive.

Blocked requests get a `403` (HTTPS tunnels are refused at `CONNECT`) and are
logged to `http_requests` with `blocked = 1`. A missing or malformed
`filter.json` disables filtering (fail-open).

Every logged request also records the policy that was active when it was
handled: `filter_mode` (`open`, `allow`, or `deny`) and, for blocked rows,
`block_reason` — `deny-match` (host matched the `deny` list) or `allow-miss`
(host matched nothing on the `allow` list). Rows written before this column
existed have `NULL` in both.

Additional environment variable: `PROXY_FILTER_PATH` (default `/data/filter.json`).

## Streaming RPCs

Bodies are normally buffered in full before being forwarded. Requests and
responses with a streaming RPC content type (`application/grpc*`,
`application/connect+*` — e.g. Cursor's agent over HTTP/2) are streamed
instead, since bidirectional calls would otherwise deadlock. Their bodies are
still logged once each side's stream ends. The request row is written when the
headers arrive and is filtered there; a blocked streaming request has its
stream reset instead of getting a `403`, since a response can't be sent before
the client finishes sending.

## Secrets in the log

The proxy sees every request in plain text, so credentials are redacted before
a row is written. Upstream servers still receive the original request; only
the stored copy changes.

Names below are compared without case, `_` or `-`, so `access_token`,
`accessToken` and `access-token` are one name.

- **Headers**, request and response:
  - `Authorization`, `Proxy-Authorization` and other headers ending in
    `authorization` (`cf-aig-authorization`) keep their scheme
    (`Bearer <redacted>`);
  - `Cookie` and `Set-Cookie` keep the cookie names (`session=<redacted>`); a
    cookie without a name becomes `<redacted>`;
  - any other header whose name contains `auth`, ends in `-key` or `_key`
    (`x-api-key`, `Ocp-Apim-Subscription-Key`), contains `api-key`, or has a
    dash-separated part ending in `token`, `secret`, `password`, `passwd`,
    `apikey`, `jwt`, `assertion`, `credential` or `cookie` (`x-csrftoken`)
    becomes `<redacted>`;
  - `Location`, `Content-Location` and `Referer` get the URL rules below;
  - in `Sec-WebSocket-Protocol`, a subprotocol carrying a key
    (`openai-insecure-api-key.<redacted>`,
    `base64url.bearer.authorization.k8s.io.<redacted>`) loses the key.

  `WWW-Authenticate`, `Proxy-Authenticate` and HTTP/2 pseudo headers are left
  alone.
- **URLs** in `path`, `query`, `url` and the URL headers: the whole value, up
  to the next `&`, of query parameters and `name=value` pairs in the fragment
  (`#access_token=...`, also after the `?` of a hash route `#/cb?code=...`)
  named like a secret body key (below), `key`, `code`, `sig`, `token`, or
  anything ending in `signature` (`X-Amz-Signature`, `X-Goog-Signature`); and
  the password in `https://user:password@host` and in a protocol-relative
  `//user:password@host`. A URL in any other value (`next=...`), as sent or
  percent-encoded, gets the same rules; a value nested more than six levels
  deep (each percent-encoding counts as one) is redacted whole.
- **JSON and form bodies** up to 1 MiB, also sent as `text/plain` or without a
  type when they start with `{` or `[` (after a byte order mark, if any):
  - the value of any key ending in `token`, `secret`, `password`, `passwd`,
    `passphrase`, `passwordconfirmation`, `apikey`, `verifier`, `assertion`,
    `credential`, `authorization`, `cookie`, `privatekey`, `secretkey` or
    `secretaccesskey` (`refresh_token`, `subject_token`, `client_assertion`,
    `ANTHROPIC_API_KEY`, `SecretAccessKey`, `proxy_authorization`,
    `set_cookie`), and of the keys `raw_key`, `device_code`, `auth` and `jwt`,
    at any depth. Counters such as `max_tokens` don't end in `token`;
  - `token` when an `expires_at`, `expires_in`, `expiration`, `expiry`,
    `expires` or `token_type_hint` (OAuth revocation and introspection) sits
    next to it;
  - a list or object under such a key loses every value in it. The exception
    is a JSON Schema's property list (`properties`, `patternProperties`,
    `definitions`, `$defs`): there a property keeps its schema when it reads
    as one, with a `type` naming JSON types, `$ref`, `anyOf`, `oneOf`,
    `allOf`, `enum`, `const`, `items` or `properties`. So a tool's
    `input_schema` with a `password` property stays readable, while a string
    or number under a secret key is redacted even there.

  Streaming RPC bodies of type `application/connect+json`,
  `application/grpc+json` and `application/grpc-web+json` are redacted message
  by message and framed again; end-of-stream and trailer messages are kept as
  they are. A message that is cut off, compressed or not JSON is stored as
  `<redaction failed>`.

  Bodies are decoded first: gzip (every member, NUL padding allowed), deflate,
  Zstandard (every frame, windows up to 8 MiB as RFC 9659 allows), Brotli, and
  several of them stacked. A body that changed is stored re-serialized
  compactly and re-encoded the same way, at a low compression level to keep
  the proxy fast. Bodies of other types are never decoded. A body declared
  JSON or form that can't be decoded (unknown encoding, corrupt or cut off) is
  stored as `<redaction failed>`, and so is a body declared JSON that isn't
  valid JSON (corrupt or cut off) when it holds a key that may be one of the
  above. Without such a key it is stored as it is. An object that repeats a
  member name keeps only the last value, as JSON parsers do; such a document
  with a key like those above is always stored re-serialized, so the earlier
  values never reach the log unchecked.

  Decoding stops at 1 MiB. With brotli 1.2 or later its output limit does
  this; older brotli releases (the image's mitmproxy pins `brotli<=1.1.0`) are
  fed one byte per call, which caps a call at one 16 MiB meta-block, and a
  Brotli body declared JSON or form over 64 KiB is stored as
  `<redaction failed>`.

Not covered:
- free text, so a key pasted into a prompt stays in the LLM request body;
- bodies over 1 MiB, encoded or decoded; other content types, multipart forms
  among them; bodies not in UTF-8; WebSocket frames; error messages;
- a `text/plain` or untyped body whose encoding can't be undone, or that
  starts with `{` or `[` but isn't valid JSON: nothing says it is JSON, so it
  is stored as it is;
- `token` without one of the names above next to it (npm's login response
  `{"token": ...}`), since it is ordinary data elsewhere;
- secrets in a URL's path (`/bot<token>/sendMessage`) and the user name in
  `https://user@host`;
- headers that sign or prove rather than carry a credential
  (`X-Hub-Signature-256`, `DPoP`), and the obsolete `Set-Cookie2`;
- in databases from earlier versions, rows with a body over 64 MiB, which the
  scrub below can't rewrite whole: that takes a few times their size in
  memory. When such a row's URL or headers carry a credential (a large
  `git push` over HTTPS, an upload with a token), the scrub redacts them and
  replaces the body with `<body removed: too big to rewrite>`; other such rows
  stay as they are, and the scrub logs how many there are. With the proxy
  stopped, delete them and reclaim their space:

  ```sql
  DELETE FROM http_responses WHERE length(body) > 67108864;
  DELETE FROM http_requests WHERE length(body) > 67108864;
  VACUUM;
  ```
- rows that an earlier version writes to the same database after the scrub
  finished, for instance after a downgrade: the database is only scrubbed
  once per set of rules.

If redaction itself fails, the field is stored as `<redaction failed>`
rather than with its original value.

Databases written by earlier versions are scrubbed once, in the background,
when the proxy starts. The proxy keeps logging while this runs: the scrub
redacts a batch of rows first and only then writes the changed columns, in a
transaction that holds the write lock just for those writes. A batch ends
after 500 rows, after redaction has looked at about 4 MiB (decoded bodies
included), or once its rows add up to about 2 MiB, since SQLite rewrites a
whole row to change one column; a row that big is written in a transaction of
its own. Bodies over 1 MiB are never read. Progress is saved with each batch,
so a scrub stopped halfway resumes on the next start. The scrub zeroes the
old values (`secure_delete`), then waits until no reader, such as a Datasette
query, still uses the old copies in the WAL, and the WAL has started over and
been cut back (`journal_size_limit = 0`). Only then is the rules version
recorded in the `proxy_meta` table; if readers hold on for more than ten
minutes, the rows stay redacted and the WAL step runs again on the next
start. While a reader holds on, the WAL can't start over, so it grows by every
page the scrub and the proxy write meanwhile, up to about the size of the
logged rows; it shrinks back once the reader lets go. Space freed by earlier
versions can still hold old data; run `VACUUM` on `proxy.db` while the proxy
is stopped to remove it.

## Image labels

The image carries `io.vibepod.proxy.policy-schema` (filter policy format) and
`io.vibepod.proxy.version` (release version). VibePod CLI checks both before
using a proxy image, so bump the version label in the `Dockerfile` with every
release tag.

## License

MIT — see [LICENSE](LICENSE)
