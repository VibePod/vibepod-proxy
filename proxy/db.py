"""SQLite storage for HTTP proxy logs."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from redact import (
    BODY_LIMIT,
    FAILED,
    REDACTION_VERSION,
    measured_body,
    redact_query_column,
    redact_url,
    safe_body,
    safe_headers,
    safe_text,
)

logger = logging.getLogger(__name__)

_SCHEMA = """\
CREATE TABLE IF NOT EXISTS http_requests (
    id          TEXT PRIMARY KEY,
    timestamp   TEXT NOT NULL,
    method      TEXT NOT NULL,
    source_container_id   TEXT,
    source_container_name TEXT,
    profile     TEXT,
    scheme      TEXT,
    host        TEXT,
    port        INTEGER,
    path        TEXT,
    query       TEXT,
    url         TEXT,
    headers     TEXT,
    body        BLOB,
    client_ip   TEXT,
    client_port INTEGER,
    server_ip   TEXT,
    server_port INTEGER,
    blocked     INTEGER NOT NULL DEFAULT 0,
    filter_mode TEXT,
    block_reason TEXT
);

CREATE TABLE IF NOT EXISTS http_responses (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id  TEXT NOT NULL REFERENCES http_requests(id),
    timestamp   TEXT NOT NULL,
    status_code INTEGER,
    headers     TEXT,
    body        BLOB,
    bytes_in    INTEGER,
    bytes_out   INTEGER,
    duration_ms REAL
);

CREATE TABLE IF NOT EXISTS http_errors (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id  TEXT NOT NULL REFERENCES http_requests(id),
    timestamp   TEXT NOT NULL,
    error_type  TEXT,
    message     TEXT
);

CREATE TABLE IF NOT EXISTS websocket_messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id  TEXT NOT NULL REFERENCES http_requests(id),
    timestamp   TEXT NOT NULL,
    direction   TEXT NOT NULL,
    type        TEXT NOT NULL,
    content     BLOB
);

CREATE INDEX IF NOT EXISTS idx_http_requests_ts ON http_requests(timestamp);
CREATE INDEX IF NOT EXISTS idx_http_requests_host ON http_requests(host);
CREATE INDEX IF NOT EXISTS idx_http_requests_source_container_name
    ON http_requests(source_container_name);
CREATE INDEX IF NOT EXISTS idx_http_requests_profile ON http_requests(profile);
CREATE INDEX IF NOT EXISTS idx_http_responses_req ON http_responses(request_id);
CREATE INDEX IF NOT EXISTS idx_websocket_messages_req ON websocket_messages(request_id);

CREATE TABLE IF NOT EXISTS proxy_meta (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL
);

"""

_REDACTION_KEY = "redaction_version"
_PROGRESS_KEY = "redaction_progress"
# The addon writes on mitmproxy's event loop. The only other writer is the
# scrub, whose transactions are short, so this wait is a safety margin.
_BUSY_TIMEOUT = 15.0
# The scrub redacts a batch of rows, then writes the changes in one
# transaction. SQLite rewrites a whole row to change one column, so a batch
# rewrites rows of about this many bytes in all, and a row this big gets a
# transaction of its own.
_SCRUB_BATCH_BYTES = 2 * 1024 * 1024
# A batch also stops once redaction has looked at this many bytes, decoded
# bodies included: a small compressed body can cost as much as a big plain one.
_SCRUB_BATCH_WORK = 4 * 1024 * 1024
_SCRUB_BATCH_ROWS = 500
# Rewriting a row takes a few times its size in memory, so the body of a row
# bigger than this is never kept in a rewrite: when the row's URL or headers
# carry a credential, the body is replaced along with it, which spares SQLite
# loading it. Other such rows are left as they are, and counted.
_SCRUB_MAX_BODY = 64 * 1024 * 1024
_DROPPED_BODY = b"<body removed: too big to rewrite>"
# How long the scrub waits for readers to let go of old WAL frames.
_WAL_WAIT = 600.0
_WAL_POLL = 1.0
# (table, key column, columns redacted besides body)
_SCRUB_TABLES = (
    ("http_requests", "rowid", ("path", "query", "url", "headers")),
    ("http_responses", "id", ("headers",)),
)


class ScrubIncomplete(Exception):
    """Every row is redacted, but old copies may still be in the WAL."""


def _iso(ts: float | None) -> str:
    value = ts if ts is not None else datetime.now(UTC).timestamp()
    return datetime.fromtimestamp(value, tz=UTC).isoformat()


def _json_list(items: Iterable[tuple[str, str]]) -> str:
    return json.dumps(list(items))


def _headers_from_json(raw: str | None) -> list[tuple[str, str]] | None:
    """Parse a stored headers column; None if it is not the expected JSON list."""
    if not raw:
        return []
    try:
        loaded = json.loads(raw)
        return [(str(name), str(value)) for name, value in loaded]
    except (ValueError, TypeError):
        return None


def _scrubbed_headers(raw: str | None, headers: list[tuple[str, str]] | None) -> str | None:
    if headers is None:
        return _json_list([(FAILED, "")])
    return _json_list(safe_headers(headers)) if raw else raw


@dataclass
class RequestRecord:
    request_id: str
    timestamp: str
    method: str
    source_container_id: str | None
    source_container_name: str | None
    profile: str | None
    scheme: str | None
    host: str | None
    port: int | None
    path: str | None
    query: str | None
    url: str | None
    headers: str
    body: bytes
    client_ip: str | None
    client_port: int | None
    server_ip: str | None
    server_port: int | None
    blocked: int = 0
    filter_mode: str | None = None
    block_reason: str | None = None


@dataclass
class ResponseRecord:
    request_id: str
    timestamp: str
    status_code: int | None
    headers: str
    body: bytes
    bytes_in: int
    bytes_out: int
    duration_ms: float | None


@dataclass
class ErrorRecord:
    request_id: str
    timestamp: str
    error_type: str | None
    message: str | None


@dataclass
class WebSocketMessageRecord:
    request_id: str
    timestamp: str
    direction: str  # "client_to_server" or "server_to_client"
    type: str  # "text" or "binary"
    content: bytes


class ProxyDB:
    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(self._path),
            timeout=_BUSY_TIMEOUT,
            check_same_thread=False,
        )
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode=WAL")
        # The WAL starts over after a complete checkpoint. With this limit the
        # write that starts it over also cuts the file back, so old row
        # versions (secrets from before the scrub) don't linger in its tail.
        # It stays 0 after the scrub, when a larger limit would do: it costs a
        # truncate per restart and regrowing the file, little next to the
        # commit per logged row, and one setting is simpler to reason about.
        self._conn.execute("PRAGMA journal_size_limit = 0")
        existing = self._table_exists("http_requests")
        # Backfill columns first: _SCHEMA's indexes reference columns that
        # databases from older versions may not have yet.
        self._migrate_schema()
        self._conn.executescript(_SCHEMA)
        if not existing and self.redaction_version() is None:
            # A new database only ever receives redacted rows.
            self._set_redaction_version(self._conn)
        self._scrub_thread: threading.Thread | None = None

    def close(self) -> None:
        self._conn.close()

    def _table_exists(self, table: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table,),
        ).fetchone()
        return row is not None

    def redaction_version(self) -> int | None:
        row = self._conn.execute(
            "SELECT value FROM proxy_meta WHERE key = ?",
            (_REDACTION_KEY,),
        ).fetchone()
        return int(row[0]) if row else None

    @staticmethod
    def _set_redaction_version(conn: sqlite3.Connection) -> None:
        conn.execute(
            "INSERT OR REPLACE INTO proxy_meta (key, value) VALUES (?, ?)",
            (_REDACTION_KEY, str(REDACTION_VERSION)),
        )
        conn.commit()

    def needs_scrub(self) -> bool:
        version = self.redaction_version()
        return version is None or version < REDACTION_VERSION

    def start_scrub(self) -> threading.Thread | None:
        """Redact rows written before the current rules, without blocking startup.

        Runs once per rules version: the version is recorded only after every
        row was checked and no old copy is left in the WAL. An interrupted scrub
        resumes from its saved progress on the next load.
        """
        if not self.needs_scrub():
            return None
        thread = threading.Thread(
            target=self._scrub_safely,
            name="proxy-db-scrub",
            daemon=True,
        )
        self._scrub_thread = thread
        thread.start()
        return thread

    def _scrub_safely(self) -> None:
        try:
            scrubbed = scrub_database(self._path)
        except ScrubIncomplete:
            logger.warning(
                "Old log rows in %s are redacted, but a reader kept their old copies in "
                "the WAL; finishing on next start",
                self._path,
            )
            return
        except Exception:
            logger.exception("Scrubbing secrets from %s failed; retrying on next start", self._path)
            return
        logger.info("Scrubbed secrets from %d logged rows in %s", scrubbed, self._path)

    def insert_request(self, record: RequestRecord) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO http_requests "
            "(id, timestamp, method, source_container_id, source_container_name, profile, "
            "scheme, host, port, path, query, url, headers, body, "
            "client_ip, client_port, server_ip, server_port, blocked, "
            "filter_mode, block_reason) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.request_id,
                record.timestamp,
                record.method,
                record.source_container_id,
                record.source_container_name,
                record.profile,
                record.scheme,
                record.host,
                record.port,
                record.path,
                record.query,
                record.url,
                record.headers,
                record.body,
                record.client_ip,
                record.client_port,
                record.server_ip,
                record.server_port,
                record.blocked,
                record.filter_mode,
                record.block_reason,
            ),
        )
        self._conn.commit()

    def finish_streamed_request(
        self,
        request_id: str,
        *,
        body: bytes,
        server_ip: str | None,
        server_port: int | None,
        headers: Iterable[tuple[str, str]] = (),
    ) -> bool:
        """Fill in what a streamed request only knows once its stream ends.

        *headers* are the request's headers: they decide whether the body is
        redacted (see redact.redact_body). bytes_in counts the body as sent.

        UPDATE, not INSERT OR REPLACE: REPLACE deletes the row first, which
        responses that arrived mid-stream would block via the foreign key.
        A response that finished first only saw part of the request body,
        so its bytes_in is corrected too. Returns False if no request row
        exists.
        """
        updated = self._conn.execute(
            "UPDATE http_requests SET body = ?, "
            "server_ip = COALESCE(?, server_ip), server_port = COALESCE(?, server_port) "
            "WHERE id = ?",
            (safe_body(body, headers), server_ip, server_port, request_id),
        ).rowcount
        self._conn.execute(
            "UPDATE http_responses SET bytes_in = ? WHERE request_id = ?",
            (len(body), request_id),
        )
        self._conn.commit()
        return updated > 0

    def insert_response(self, record: ResponseRecord) -> None:
        self._conn.execute(
            "INSERT INTO http_responses "
            "(request_id, timestamp, status_code, headers, body, bytes_in, bytes_out, duration_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.request_id,
                record.timestamp,
                record.status_code,
                record.headers,
                record.body,
                record.bytes_in,
                record.bytes_out,
                record.duration_ms,
            ),
        )
        self._conn.commit()

    def insert_websocket_message(self, record: WebSocketMessageRecord) -> None:
        self._conn.execute(
            "INSERT INTO websocket_messages (request_id, timestamp, direction, type, content) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                record.request_id,
                record.timestamp,
                record.direction,
                record.type,
                record.content,
            ),
        )
        self._conn.commit()

    def insert_error(self, record: ErrorRecord) -> None:
        self._conn.execute(
            "INSERT INTO http_errors (request_id, timestamp, error_type, message) "
            "VALUES (?, ?, ?, ?)",
            (record.request_id, record.timestamp, record.error_type, record.message),
        )
        self._conn.commit()

    @staticmethod
    def build_request(
        *,
        request_id: str,
        timestamp: float | None,
        method: str,
        source_container_id: str | None,
        source_container_name: str | None,
        profile: str | None = None,
        scheme: str | None,
        host: str | None,
        port: int | None,
        path: str | None,
        query: str | None,
        url: str | None,
        headers: Iterable[tuple[str, str]],
        body: bytes | None,
        client_ip: str | None,
        client_port: int | None,
        server_ip: str | None,
        server_port: int | None,
        blocked: bool = False,
        filter_mode: str | None = None,
        block_reason: str | None = None,
    ) -> RequestRecord:
        headers = list(headers)
        return RequestRecord(
            request_id=request_id,
            timestamp=_iso(timestamp),
            method=method,
            source_container_id=source_container_id,
            source_container_name=source_container_name,
            profile=profile,
            scheme=scheme,
            host=host,
            port=port,
            path=safe_text(redact_url, path),
            query=safe_text(redact_query_column, query),
            url=safe_text(redact_url, url),
            headers=_json_list(safe_headers(headers)),
            body=safe_body(body, headers) or b"",
            client_ip=client_ip,
            client_port=client_port,
            server_ip=server_ip,
            server_port=server_port,
            blocked=1 if blocked else 0,
            filter_mode=filter_mode,
            block_reason=block_reason,
        )

    @staticmethod
    def build_websocket_message(
        *,
        request_id: str,
        timestamp: float | None,
        direction: str,
        msg_type: str,
        content: bytes | None,
    ) -> WebSocketMessageRecord:
        return WebSocketMessageRecord(
            request_id=request_id,
            timestamp=_iso(timestamp),
            direction=direction,
            type=msg_type,
            content=content or b"",
        )

    def _migrate_schema(self) -> None:
        """Backfill columns on existing databases created by older versions."""
        self._ensure_column("http_requests", "source_container_id", "TEXT")
        self._ensure_column("http_requests", "source_container_name", "TEXT")
        self._ensure_column("http_requests", "profile", "TEXT")
        self._ensure_column("http_requests", "blocked", "INTEGER NOT NULL DEFAULT 0")
        self._ensure_column("http_requests", "filter_mode", "TEXT")
        self._ensure_column("http_requests", "block_reason", "TEXT")

    def _ensure_column(self, table: str, column: str, definition: str) -> None:
        rows = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
        if not rows:
            # Table does not exist yet; _SCHEMA will create it in full.
            return
        existing = {str(row[1]) for row in rows}
        if column in existing:
            return
        self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
        self._conn.commit()

    @staticmethod
    def build_response(
        *,
        request_id: str,
        timestamp: float | None,
        status_code: int | None,
        headers: Iterable[tuple[str, str]],
        body: bytes | None,
        bytes_in: int,
        bytes_out: int,
        duration_ms: float | None,
    ) -> ResponseRecord:
        headers = list(headers)
        return ResponseRecord(
            request_id=request_id,
            timestamp=_iso(timestamp),
            status_code=status_code,
            headers=_json_list(safe_headers(headers)),
            body=safe_body(body, headers) or b"",
            bytes_in=bytes_in,
            bytes_out=bytes_out,
            duration_ms=duration_ms,
        )

    @staticmethod
    def build_error(
        *,
        request_id: str,
        timestamp: float | None,
        error_type: str | None,
        message: str | None,
    ) -> ErrorRecord:
        return ErrorRecord(
            request_id=request_id,
            timestamp=_iso(timestamp),
            error_type=error_type,
            message=message,
        )


def _scrubbed(columns: tuple[str, ...], row: tuple) -> tuple[dict[str, object], int]:
    """New values for the columns of *row* that redaction changes, and the
    bytes redaction looked at.

    *row* is (key, *columns, body or None, length of body); the body is None
    when it is over BODY_LIMIT, which redaction leaves alone anyway.
    """
    values = dict(zip(columns, row[1 : 1 + len(columns)], strict=True))
    body = row[-2]
    headers = _headers_from_json(values["headers"])
    changed: dict[str, object] = {}
    work = 0
    for column, value in values.items():
        if column == "headers":
            new = _scrubbed_headers(value, headers)
        elif column == "query":
            new = safe_text(redact_query_column, value)
        else:
            new = safe_text(redact_url, value)
        work += len(value) if isinstance(value, str) else 0
        if new != value:
            changed[column] = new
    if body is not None:
        new_body, body_work = measured_body(body, headers or [])
        work += body_work
        if new_body != body:
            changed["body"] = new_body
    return changed, work


def _row_size(row: tuple) -> int:
    """Bytes that rewriting *row* costs. SQLite rewrites the whole record on an
    UPDATE, so a body over BODY_LIMIT counts even though it isn't read."""
    columns = sum(len(value) for value in row[1:-2] if isinstance(value, str | bytes))
    return columns + (row[-1] or 0)


@dataclass(frozen=True)
class _Limits:
    batch_bytes: int
    batch_work: int
    batch_rows: int
    max_body: int


def _load_progress(conn: sqlite3.Connection) -> tuple[int, int, int]:
    """(table index, last key done, rows skipped) of an interrupted scrub of these rules."""
    row = conn.execute("SELECT value FROM proxy_meta WHERE key = ?", (_PROGRESS_KEY,)).fetchone()
    try:
        progress = json.loads(row[0]) if row else {}
        if progress.get("version") == REDACTION_VERSION:
            return (
                int(progress["table"]),
                int(progress["after"]),
                int(progress.get("skipped", 0)),
            )
    except (ValueError, TypeError, KeyError, AttributeError):
        pass
    return 0, 0, 0


def _save_progress(conn: sqlite3.Connection, table: int, after: int, skipped: int) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO proxy_meta (key, value) VALUES (?, ?)",
        (
            _PROGRESS_KEY,
            json.dumps(
                {
                    "version": REDACTION_VERSION,
                    "table": table,
                    "after": after,
                    "skipped": skipped,
                },
            ),
        ),
    )


def _scrub_table(
    conn: sqlite3.Connection,
    index: int,
    after: int,
    skipped: int,
    limits: _Limits,
) -> tuple[int, int]:
    """Scrub one table from key *after* on; return (rows changed, rows skipped in all)."""
    table, key, columns = _SCRUB_TABLES[index]
    select = (
        f"SELECT {key}, {', '.join(columns)}, "
        "CASE WHEN length(body) <= ? THEN body END, length(body) "
        f"FROM {table} WHERE {key} > ? ORDER BY {key} LIMIT ?"
    )
    changed = 0
    while True:
        updates: list[tuple[dict[str, object], object]] = []
        last = None
        rows = size = work = 0
        cursor = conn.execute(select, (BODY_LIMIT, after, limits.batch_rows))
        for row in cursor:
            record = _row_size(row)
            if rows and size + record > limits.batch_bytes:
                break  # it starts the next batch, alone if it is this big
            new, row_work = _scrubbed(columns, row)
            if (row[-1] or 0) > limits.max_body:
                if new:
                    new["body"] = _DROPPED_BODY
                    logger.warning(
                        "Removed the %d MiB body of %s row %s with its credentials: "
                        "the row is too big to rewrite",
                        (row[-1] or 0) // (1024 * 1024),
                        table,
                        row[0],
                    )
                else:
                    skipped += 1
            if new:
                updates.append((new, row[0]))
            last = row[0]
            rows += 1
            size += record
            work += row_work
            if size >= limits.batch_bytes or work >= limits.batch_work:
                break
        cursor.close()
        if last is None:
            return changed, skipped
        # Rows were read and redacted before this write transaction, so it
        # only holds the lock for the writes. That is safe: the addon only
        # changes rows it wrote itself, already redacted, and redacting those
        # again changes nothing, so they are never written here.
        for new, row_key in updates:
            assignments = ", ".join(f"{column} = ?" for column in new)
            conn.execute(
                f"UPDATE {table} SET {assignments} WHERE {key} = ?",
                (*new.values(), row_key),
            )
        _save_progress(conn, index, last, skipped)
        conn.commit()
        changed += len(updates)
        after = last


def _wal_header(path: Path) -> bytes | None:
    try:
        with open(f"{path}-wal", "rb") as wal:
            # The checkpoint sequence and salts change whenever the WAL restarts.
            return wal.read(24)
    except FileNotFoundError:
        return None


def _clear_wal(
    conn: sqlite3.Connection,
    path: Path,
    skipped: int,
    wait: float,
    poll: float,
) -> bool:
    """Wait until no WAL frame from before the scrub is left; False on timeout.

    A complete checkpoint copies the WAL into the database file. The next write
    then starts the WAL over, and journal_size_limit = 0 cuts the file back to
    that write, so the old frames are gone. A reader still using old frames
    blocks both, so this retries. PASSIVE checkpoints never wait for readers and
    never hold up the addon's writes.
    """
    deadline = time.monotonic() + wait
    while True:
        busy, log, checkpointed = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        if busy == 0 and log == -1:
            return True  # not in WAL mode
        if busy == 0 and log == checkpointed:
            before = _wal_header(path)
            _save_progress(conn, len(_SCRUB_TABLES), 0, skipped)
            conn.commit()
            after = _wal_header(path)
            if before is None or after != before:
                return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll)


def scrub_database(
    path: str | Path,
    *,
    batch_bytes: int = _SCRUB_BATCH_BYTES,
    batch_work: int = _SCRUB_BATCH_WORK,
    batch_rows: int = _SCRUB_BATCH_ROWS,
    max_body: int = _SCRUB_MAX_BODY,
    wal_wait: float = _WAL_WAIT,
    wal_poll: float = _WAL_POLL,
) -> int:
    """Redact every logged request and response in place; return rows changed.

    Uses its own connection so it can run beside the addon's writer. Only
    changed columns are written, with secure_delete so the replaced values are
    zeroed in the file. Progress is saved with each batch, so an interrupted
    scrub resumes. A body over *max_body* is not read: if its row needs other
    changes, it is replaced with a marker, otherwise the row is left alone and
    counted in a warning. The rules version is recorded once no old copy of a row is
    left in the WAL; if readers keep one past *wal_wait*, ScrubIncomplete.
    """
    # SQLite follows a symlink to the database and keeps the WAL beside the
    # real file, so that is where _clear_wal must look.
    path = Path(path).resolve()
    limits = _Limits(batch_bytes, batch_work, batch_rows, max_body)
    conn = sqlite3.connect(str(path), timeout=30)
    try:
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("PRAGMA journal_size_limit = 0")
        start, after, skipped = _load_progress(conn)
        changed = 0
        for index in range(start, len(_SCRUB_TABLES)):
            table_changed, skipped = _scrub_table(conn, index, after, skipped, limits)
            changed += table_changed
            after = 0
        if not _clear_wal(conn, path, skipped, wal_wait, wal_poll):
            raise ScrubIncomplete(str(path))
        conn.execute("DELETE FROM proxy_meta WHERE key = ?", (_PROGRESS_KEY,))
        ProxyDB._set_redaction_version(conn)
    finally:
        conn.close()
    if skipped:
        logger.warning(
            "%d logged rows in %s have a body over %d MiB that was not checked "
            "for secrets; the README shows how to delete them",
            skipped,
            path,
            max_body // (1024 * 1024),
        )
    return changed


def get_db_path() -> Path:
    env = os.environ.get("PROXY_DB_PATH")
    return Path(env) if env else Path("/data/proxy.db")
