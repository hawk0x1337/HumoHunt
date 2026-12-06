"""Bounded local SQLite spool. The caller owns a private local directory."""

import hashlib
import json
import re
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from shutil import disk_usage
from threading import Lock
from time import time_ns
from types import TracebackType
from typing import Any, Self
from uuid import uuid4

from pydantic import ValidationError

from humohunt.data.model import NormalizedEvent, TimeBasis
from humohunt.storage.contract import (
    FORMAT_VERSION,
    MAX_BATCH,
    MAX_CONSUMERS,
    MAX_RECORD_BYTES,
    Receipt,
    StorageError,
    StoredEvidence,
)

_SCHEMA = (
    "CREATE TABLE settings(capacity INTEGER NOT NULL, spool_id TEXT NOT NULL)",
    "CREATE TABLE diagnostics(seq INTEGER PRIMARY KEY, committed INTEGER NOT NULL,"
    "kind TEXT NOT NULL, reason TEXT NOT NULL)",
    "CREATE TABLE evidence(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,"
    "source TEXT NOT NULL, stamp TEXT NOT NULL, committed INTEGER NOT NULL,"
    "payload BLOB NOT NULL, digest BLOB NOT NULL)",
    "CREATE TABLE consumers(name TEXT PRIMARY KEY, frontier INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE ack(consumer TEXT REFERENCES consumers(name),"
    "seq INTEGER REFERENCES evidence(seq) ON DELETE CASCADE, PRIMARY KEY(consumer,seq))",
)
_APPLICATION_ID = 0x48554D4F
DEFAULT_CAPACITY = 64 * 1024 * 1024
# Conservative operational charge for an ASCII consumer key and sequence in both B-trees.
ACK_BYTES_PER_OBLIGATION = 512


def _limit(limit: int) -> None:
    if type(limit) is not int or not 1 <= limit <= MAX_BATCH:
        raise StorageError("invalid_batch_limit")


def _utc(value: datetime) -> str:
    if value.utcoffset() is None:
        raise StorageError("timezone_required")
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def _payload(event: NormalizedEvent) -> bytes:
    # Sorted keys make equivalent JSON object insertion orders idempotent.
    try:
        payload = json.dumps(
            event.model_dump(mode="json"),
            sort_keys=True,
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise StorageError("invalid_evidence") from exc
    if len(payload) > MAX_RECORD_BYTES:
        raise StorageError("record_capacity")
    return payload


def _read(row: tuple[int, bytes, bytes]) -> StoredEvidence:
    seq, payload, digest = row
    if not isinstance(payload, bytes) or len(payload) > MAX_RECORD_BYTES:
        raise StorageError("record_corruption")
    if hashlib.sha256(payload).digest() != digest:
        raise StorageError("record_corruption")
    try:
        return StoredEvidence(seq, NormalizedEvent.model_validate_json(payload))
    except ValidationError:
        raise StorageError("record_schema_invalid") from None


def _sqlite_failure(exc: sqlite3.Error) -> StorageError:
    code = (getattr(exc, "sqlite_errorcode", 0) or 0) & 255
    if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        return StorageError("storage_busy", retryable=True)
    if code == sqlite3.SQLITE_FULL:
        return StorageError("storage_capacity")
    if code in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
        return StorageError("storage_corruption")
    return StorageError("storage_io_failure")


class SQLiteSpool:
    """One serialized connection. Separate processes coordinate through SQLite locks."""

    def __init__(self, path: Path, *, capacity: int = DEFAULT_CAPACITY) -> None:
        if type(capacity) is not int or not 64 * 1024 <= capacity <= 1 << 40:
            raise StorageError("invalid_capacity")
        self._path = path.resolve()
        self._lock = Lock()
        try:
            self._db = sqlite3.connect(
                self._path, timeout=1, isolation_level=None, check_same_thread=False
            )
        except sqlite3.Error as exc:
            raise _sqlite_failure(exc) from None
        try:
            self._initialize(capacity)
        except BaseException:
            self.close()
            raise

    def _initialize(self, capacity: int) -> None:
        with self._operation() as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA cache_spill=OFF")
            mode = db.execute("PRAGMA journal_mode").fetchone()[0]
            if mode.lower() != "delete":
                raise StorageError("unsupported_journal_mode")
        with self._operation(write=True) as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            application = db.execute("PRAGMA application_id").fetchone()[0]
            if version or application:
                if (version, application) != (FORMAT_VERSION, _APPLICATION_ID):
                    raise StorageError("unsupported_storage_format")
            else:
                if db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                    raise StorageError("unsupported_storage_format")
                for statement in _SCHEMA:
                    db.execute(statement)
                db.execute("INSERT INTO settings VALUES(?,?)", (capacity, uuid4().hex))
                db.execute(f"PRAGMA application_id={_APPLICATION_ID}")
                db.execute(f"PRAGMA user_version={FORMAT_VERSION}")
            settings = db.execute("SELECT capacity,spool_id FROM settings LIMIT 2").fetchall()
            if (
                len(settings) != 1
                or not isinstance(settings[0][1], str)
                or not re.fullmatch(r"[0-9a-f]{32}", settings[0][1])
            ):
                raise StorageError("invalid_storage_metadata")
            configured, self.spool_id = settings[0]
            if type(configured) is not int or configured != capacity:
                raise StorageError("storage_capacity_mismatch")
            self._page_bytes = int(db.execute("PRAGMA page_size").fetchone()[0])
            self._max_pages = capacity // self._page_bytes
            self._reserve_pages = max(2, self._max_pages // 8)
            # Rollback allowance includes original pages, journal headers and alignment.
            self._journal_allowance = 2 * self._max_pages * self._page_bytes + 65536
            self._combined_budget = self._max_pages * self._page_bytes + self._journal_allowance
            actual = db.execute(f"PRAGMA max_page_count={self._max_pages}").fetchone()[0]
            if actual != self._max_pages:
                raise StorageError("existing_storage_exceeds_capacity")

    @contextmanager
    def _operation(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                if write:
                    self._db.execute("BEGIN IMMEDIATE")
                yield self._db
                if write:
                    self._db.commit()
            except BaseException as exc:
                if write and self._db.in_transaction:
                    self._db.rollback()
                if isinstance(exc, sqlite3.Error):
                    raise _sqlite_failure(exc) from None
                raise

    def _ack_reserve_pages(self, records: int) -> int:
        budget = records * MAX_CONSUMERS * ACK_BYTES_PER_OBLIGATION
        return (budget + self._page_bytes - 1) // self._page_bytes

    def _check_admission(self, db: sqlite3.Connection) -> None:
        pages = int(db.execute("PRAGMA page_count").fetchone()[0])
        free = int(db.execute("PRAGMA freelist_count").fetchone()[0])
        records = int(db.execute("SELECT count(*) FROM evidence").fetchone()[0])
        # Charge all supported destinations, including those that may be registered later.
        if pages - free + self._ack_reserve_pages(records) > self._max_pages - self._reserve_pages:
            raise StorageError("ingestion_reserve")
        try:
            journal = self._journal_bytes()
            available = disk_usage(self._path.parent).free
        except OSError:
            raise StorageError("storage_io_failure") from None
        if pages * self._page_bytes + journal > self._combined_budget:
            raise StorageError("storage_budget")
        if available < self._journal_allowance + self._reserve_pages * self._page_bytes:
            raise StorageError("filesystem_headroom")

    def _journal_bytes(self) -> int:
        try:
            return self._path.with_name(self._path.name + "-journal").stat().st_size
        except FileNotFoundError:
            return 0

    def append(self, event: NormalizedEvent) -> Receipt:
        return self.append_batch([event])[0]

    def append_batch(self, events: Sequence[NormalizedEvent]) -> list[Receipt]:
        _limit(len(events))
        with self._operation(write=True) as db:
            receipts = [self._insert(db, event, live=False) for event in events]
            if any(receipt.inserted for receipt in receipts):
                self._check_admission(db)
            return receipts

    def append_live(self, event: NormalizedEvent) -> Receipt:
        """Retain the first committed receipt when a source bookmark replays."""
        with self._operation(write=True) as db:
            receipt = self._insert(db, event, live=True)
            if receipt.inserted:
                self._check_admission(db)
            return receipt

    @staticmethod
    def _insert(db: sqlite3.Connection, event: NormalizedEvent, *, live: bool) -> Receipt:
        payload = _payload(event)
        row = db.execute(
            "SELECT seq,CASE WHEN length(payload)<=? THEN payload END,digest"
            " FROM evidence WHERE id=?",
            (MAX_RECORD_BYTES, event.event_id),
        ).fetchone()
        if row is not None:
            persisted = _read(row)
            if row[1] != payload and not (live and _same_live(persisted.event, event)):
                raise StorageError("evidence_id_conflict")
            return Receipt(persisted.sequence, False)
        cursor = db.execute(
            "INSERT INTO evidence(id,source,stamp,committed,payload,digest) VALUES(?,?,?,?,?,?)",
            (
                event.event_id,
                event.source_type,
                _utc(event.event_time),
                time_ns(),
                payload,
                hashlib.sha256(payload).digest(),
            ),
        )
        assert cursor.lastrowid is not None  # noqa: S101 - SQLite INSERT rowid invariant
        return Receipt(cursor.lastrowid, True)

    def record_diagnostic(self, kind: str, reason: str) -> None:
        if (kind, reason) not in (
            ("rejected", "invalid_or_oversized_event"),
            ("quarantined", "normalization_rejected"),
        ):
            raise StorageError("invalid_diagnostic")
        with self._operation(write=True) as db:
            db.execute(
                "INSERT INTO diagnostics(committed,kind,reason) VALUES(?,?,?)",
                (time_ns(), kind, reason),
            )
            self._check_admission(db)

    def replay(
        self,
        *,
        after: int = 0,
        limit: int = MAX_BATCH,
        source: str | None = None,
        evidence_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[StoredEvidence]:
        _limit(limit)
        if type(after) is not int or not 0 <= after < 1 << 63:
            raise StorageError("invalid_cursor")
        with self._operation() as db:
            return [
                _read(row)
                for row in db.execute(
                    "SELECT seq,CASE WHEN length(payload)<=? THEN payload END,digest FROM evidence"
                    " WHERE seq > ?"
                    " AND (? IS NULL OR source=?) AND (? IS NULL OR id=?)"
                    " AND (? IS NULL OR stamp>=?) AND (? IS NULL OR stamp<?)"
                    " ORDER BY seq LIMIT ?",
                    (
                        MAX_RECORD_BYTES,
                        after,
                        source,
                        source,
                        evidence_id,
                        evidence_id,
                        *([_utc(since) if since else None] * 2),
                        *([_utc(until) if until else None] * 2),
                        limit,
                    ),
                )
            ]

    @staticmethod
    def _require_consumer(db: sqlite3.Connection, consumer: str) -> None:
        if not db.execute("SELECT 1 FROM consumers WHERE name=?", (consumer,)).fetchone():
            raise StorageError("unknown_consumer")

    def register(self, consumer: str) -> None:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", consumer):
            raise StorageError("invalid_consumer")
        with self._operation(write=True) as db:
            if db.execute("SELECT 1 FROM consumers WHERE name=?", (consumer,)).fetchone():
                return
            if db.execute("SELECT count(*) FROM consumers").fetchone()[0] >= MAX_CONSUMERS:
                raise StorageError("consumer_capacity")
            db.execute("INSERT INTO consumers(name) VALUES(?)", (consumer,))

    def unregister_empty(self, consumer: str) -> None:
        """Explicit removal only after retained evidence has been cleared under policy."""
        with self._operation(write=True) as db:
            self._require_consumer(db, consumer)
            if db.execute("SELECT 1 FROM evidence LIMIT 1").fetchone() is not None:
                raise StorageError("consumer_removal_requires_empty_evidence")
            db.execute("DELETE FROM consumers WHERE name=?", (consumer,))

    def pending(self, consumer: str, *, limit: int = MAX_BATCH) -> list[StoredEvidence]:
        _limit(limit)
        with self._operation() as db:
            self._require_consumer(db, consumer)
            return [
                _read(row)
                for row in db.execute(
                    "SELECT seq,CASE WHEN length(payload)<=? THEN payload END,digest"
                    " FROM evidence e WHERE seq > (SELECT frontier FROM consumers WHERE name=?)"
                    " AND NOT EXISTS"
                    " (SELECT 1 FROM ack WHERE consumer=? AND seq=e.seq)"
                    " ORDER BY seq LIMIT ?",
                    (MAX_RECORD_BYTES, consumer, consumer, limit),
                )
            ]

    def acknowledge(self, consumer: str, sequences: Sequence[int]) -> None:
        _limit(len(sequences))
        if any(type(seq) is not int or not 0 < seq < 1 << 63 for seq in sequences):
            raise StorageError("invalid_acknowledgment")
        with self._operation(write=True) as db:
            self._require_consumer(db, consumer)
            for seq in sequences:
                if not db.execute("SELECT 1 FROM evidence WHERE seq=?", (seq,)).fetchone():
                    raise StorageError("unknown_evidence_sequence")
                db.execute("INSERT OR IGNORE INTO ack VALUES(?,?)", (consumer, seq))
            # Advance only across the contiguous acknowledged prefix. Sparse receipts still
            # remain explicit; a failed or missing sequence is never skipped.
            db.execute(
                "UPDATE consumers SET frontier=coalesce("
                " (SELECT min(e.seq)-1 FROM evidence e WHERE e.seq>consumers.frontier"
                " AND NOT EXISTS(SELECT 1 FROM ack a"
                " WHERE a.consumer=consumers.name AND a.seq=e.seq)),"
                " (SELECT max(seq) FROM evidence), frontier)"
                " WHERE name=?",
                (consumer,),
            )

    def expire(self, before: datetime, *, limit: int = MAX_BATCH) -> int:
        _limit(limit)
        cutoff = _utc(before)
        with self._operation(write=True) as db:
            return db.execute(
                "DELETE FROM evidence WHERE seq IN (SELECT e.seq FROM evidence e WHERE stamp < ?"
                " AND EXISTS(SELECT 1 FROM consumers)"
                " AND NOT EXISTS(SELECT 1 FROM consumers c WHERE NOT EXISTS"
                " (SELECT 1 FROM ack a WHERE a.consumer=c.name AND a.seq=e.seq))"
                " ORDER BY e.seq LIMIT ?)",
                (cutoff, limit),
            ).rowcount

    def status(self, consumer: str | None = None) -> dict[str, int]:
        with self._operation() as db:
            total = int(db.execute("SELECT count(*) FROM evidence").fetchone()[0])
            pages = int(db.execute("PRAGMA page_count").fetchone()[0])
            free = int(db.execute("PRAGMA freelist_count").fetchone()[0])
            result = {
                "format_version": FORMAT_VERSION,
                "persisted": total,
                "diagnostics": int(db.execute("SELECT count(*) FROM diagnostics").fetchone()[0]),
                "storage_bytes": pages * self._page_bytes,
                "journal_bytes": self._journal_bytes(),
                "combined_budget": self._combined_budget,
                "journal_allowance": self._journal_allowance,
                "reserved_capacity": self._reserve_pages * self._page_bytes,
                "acknowledgment_budget": self._ack_reserve_pages(total) * self._page_bytes,
                "ingestion_available": max(
                    0,
                    self._max_pages
                    - self._reserve_pages
                    - self._ack_reserve_pages(total)
                    - pages
                    + free,
                )
                * self._page_bytes,
                "remaining_capacity": (self._max_pages - pages + free) * self._page_bytes,
            }
            if consumer is not None:
                self._require_consumer(db, consumer)
                acked = int(
                    db.execute(
                        "SELECT count(*) FROM ack WHERE consumer=?",
                        (consumer,),
                    ).fetchone()[0]
                )
                oldest = db.execute(
                    "SELECT min(committed) FROM evidence e WHERE NOT EXISTS"
                    " (SELECT 1 FROM ack WHERE consumer=? AND seq=e.seq)",
                    (consumer,),
                ).fetchone()[0]
                result.update(acknowledged=acked, pending=total - acked)
                if oldest is not None:
                    result["oldest_pending_ms"] = max(0, (time_ns() - oldest) // 1_000_000)
            return result

    def validate(self) -> int:
        with self._operation() as db:
            if any(row != ("ok",) for row in db.execute("PRAGMA quick_check")):
                raise StorageError("storage_corruption")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise StorageError("storage_corruption")
            count = 0
            for row in db.execute(
                "SELECT seq,CASE WHEN length(payload)<=? THEN payload END,digest,id,source,stamp"
                " FROM evidence ORDER BY seq",
                (MAX_RECORD_BYTES,),
            ):
                seq, payload, digest, event_id, source, stamp = row
                event = _read((seq, payload, digest)).event
                if (event_id, source, stamp) != (
                    event.event_id,
                    event.source_type,
                    _utc(event.event_time),
                ):
                    raise StorageError("record_metadata_corruption")
                count += 1
            return count

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()


def _same_live(first: NormalizedEvent, later: NormalizedEvent) -> bool:
    def stable(event: NormalizedEvent) -> dict[str, Any]:
        data = event.model_dump(mode="json", exclude={"ingest_time"})
        projection = data["ocsf"]
        if projection is not None:
            projection["metadata"].pop("logged_time", None)
        if event.time_basis is TimeBasis.MISSING:
            data.pop("event_time")
            if projection is not None:
                projection.pop("time", None)
        if data["quality"] is not None:
            quality = data["quality"]
            flags = quality["flags"]
            quality["flags"] = [flag for flag in flags if flag != "event_after_collection"]
            quality["clock_uncertain"] = (
                event.time_basis not in (TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC)
                or "source_times_disagree" in flags
            )
        return data

    return stable(first) == stable(later)
