"""Tenant-bound SQLite intelligence snapshots, with bounded writes and lookups."""

import hashlib
import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Literal, Self
from uuid import uuid4

from pydantic import ValidationError

from humohunt.intelligence.ingest import index_key, parse
from humohunt.intelligence.model import (
    TOKEN,
    ImportReceipt,
    Indicator,
    IntelError,
    Limits,
    Snapshot,
    Source,
    stamp,
)

_APP = 0x48544931
_MAX_SOURCES = 32
_MAX_KEYS = 1024
_MAX_KEY_LENGTH = 2060
_DEFAULT = Limits()
_SCHEMA = (
    "CREATE TABLE config(id TEXT, tenant TEXT, policy TEXT, limits TEXT, generation INTEGER,"
    " floor INTEGER, records INTEGER)",
    "CREATE TABLE retired(source TEXT PRIMARY KEY, generation INTEGER NOT NULL)",
    "CREATE TABLE assertion(seq INTEGER PRIMARY KEY, source TEXT NOT NULL, object TEXT NOT NULL,"
    " revision TEXT NOT NULL, generation INTEGER NOT NULL, key TEXT NOT NULL,"
    " imported TEXT NOT NULL, payload TEXT NOT NULL, digest TEXT NOT NULL,"
    " revoked INTEGER NOT NULL,"
    " UNIQUE(source,object,revision))",
    "CREATE INDEX selector ON assertion(key,generation,source,object)",
)
_LOOKUP = """
SELECT a.source,a.payload,a.imported,a.digest,a.key,a.object,a.revision,a.revoked FROM assertion a
WHERE a.key IN ({}) AND a.generation<=?
AND NOT EXISTS(SELECT 1 FROM retired r WHERE r.source=a.source AND r.generation<=?)
AND NOT EXISTS(SELECT 1 FROM assertion newer WHERE newer.source=a.source AND
    newer.object=a.object AND newer.revision>a.revision AND newer.generation<=?)
LIMIT ?
"""


class Store:
    def __init__(
        self,
        path: Path,
        tenant: str,
        sources: Sequence[Source],
        limits: Limits = _DEFAULT,
    ) -> None:
        if not TOKEN.fullmatch(tenant) or not 1 <= len(sources) <= _MAX_SOURCES:
            raise IntelError("invalid_configuration")
        self._sources = {source.id: source for source in sources}
        if len(self._sources) != len(sources):
            raise IntelError("invalid_configuration")
        self._tenant, self._limits = tenant, limits
        self._lock = Lock()
        self._closed = False
        policy = json.dumps(
            [self._sources[name].model_dump() for name in sorted(self._sources)],
            sort_keys=True,
            separators=(",", ":"),
        )
        try:
            path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            pass
        except OSError:
            raise IntelError("storage_open") from None
        try:
            self._db = sqlite3.connect(
                path, timeout=0.1, isolation_level=None, check_same_thread=False
            )
        except sqlite3.Error:
            raise IntelError("storage_open") from None
        try:
            self._initialize(policy)
        except BaseException:
            self._db.close()
            raise

    @property
    def tenant(self) -> str:
        return self._tenant

    def _initialize(self, policy: str) -> None:
        db = self._db
        with self._operation():
            if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise IntelError("unsupported_journal_mode")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA cache_size=-2048")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("BEGIN IMMEDIATE")
            fmt = (
                db.execute("PRAGMA application_id").fetchone()[0],
                db.execute("PRAGMA user_version").fetchone()[0],
            )
            if fmt == (0, 0) and not db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                for statement in _SCHEMA:
                    db.execute(statement)
                db.execute(
                    "INSERT INTO config VALUES (?,?,?,?,0,0,0)",
                    (
                        uuid4().hex,
                        self._tenant,
                        policy,
                        self._limits.model_dump_json(),
                    ),
                )
                db.execute(f"PRAGMA application_id={_APP}")
                db.execute("PRAGMA user_version=1")
            elif fmt != (_APP, 1):
                raise IntelError("unsupported_storage_version")
            row = db.execute("SELECT id,tenant,policy,limits FROM config").fetchone()
            if not row or row[1:] != (self._tenant, policy, self._limits.model_dump_json()):
                raise IntelError("storage_scope_mismatch")
            self._store_id: str = row[0]
            if (
                db.execute(f"PRAGMA max_page_count={self._limits.pages}").fetchone()[0]
                > self._limits.pages
            ):
                raise IntelError("disk_capacity")
            db.commit()

    @contextmanager
    def _operation(self) -> Iterator[None]:
        if not self._lock.acquire(blocking=False):
            raise IntelError("storage_busy")
        try:
            if self._closed:
                raise IntelError("storage_closed")
            yield
        except sqlite3.Error as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 255
            reason = {
                sqlite3.SQLITE_BUSY: "storage_busy",
                sqlite3.SQLITE_LOCKED: "storage_busy",
                sqlite3.SQLITE_FULL: "disk_capacity",
                sqlite3.SQLITE_CORRUPT: "storage_corruption",
                sqlite3.SQLITE_NOTADB: "storage_corruption",
                sqlite3.SQLITE_INTERRUPT: "lookup_deadline",
            }.get(code, "storage_failure")
            raise IntelError(reason) from None
        finally:
            try:
                if not self._closed and self._db.in_transaction:
                    self._db.rollback()
            finally:
                self._lock.release()

    def _head(self) -> tuple[int, int, int]:
        generation, floor, total = self._db.execute(
            "SELECT generation,floor,records FROM config"
        ).fetchone()
        return generation, floor, total

    def import_bytes(
        self,
        source_id: str,
        payload: bytes,
        input_format: Literal["json", "stix"],
        imported: datetime,
    ) -> ImportReceipt:
        if source_id not in self._sources:
            raise IntelError("unknown_source")
        observed = stamp(imported)
        with self._operation():
            items = parse(payload, input_format)
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM retired WHERE source=?", (source_id,)).fetchone():
                raise IntelError("retired_source")
            head, _, total = self._head()
            inserted = duplicate = stale = 0
            for item in sorted(items, key=lambda value: (value.id, stamp(value.modified))):
                outcome = self._append(source_id, item, observed, head + 1)
                inserted += outcome == "inserted"
                duplicate += outcome == "duplicate"
                stale += outcome == "stale"
                if total + inserted > self._limits.rows:
                    raise IntelError("row_capacity")
            if inserted:
                head += 1
                db.execute("UPDATE config SET generation=?,records=?", (head, total + inserted))
            db.commit()
            return ImportReceipt(head, inserted, duplicate, stale)

    def _append(
        self,
        source: str,
        item: Indicator,
        imported: str,
        generation: int,
    ) -> Literal["inserted", "duplicate", "stale"]:
        def optional(value: datetime | None) -> str | None:
            return stamp(value) if value is not None else None

        revision = stamp(item.modified)
        payload = item.model_dump(mode="json")
        payload.update(
            modified=revision,
            published=optional(item.published),
            valid_from=stamp(item.valid_from),
            valid_until=optional(item.valid_until),
        )
        payload["references"] = sorted(
            payload["references"],
            key=lambda ref: (
                ref["kind"],
                ref["id"],
                ref["technique"] or "",
                ref["relationship_id"] or "",
            ),
        )
        encoded = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        digest = _hash(encoded)
        row = self._db.execute(
            "SELECT digest FROM assertion WHERE source=? AND object=? AND revision=?",
            (source, item.id, revision),
        ).fetchone()
        if row:
            if digest != row[0]:
                raise IntelError("conflicting_revision")
            return "duplicate"
        latest = self._db.execute(
            "SELECT revision,revoked FROM assertion WHERE source=? AND object=?"
            " ORDER BY revision DESC LIMIT 1",
            (source, item.id),
        ).fetchone()
        if latest and revision < latest[0]:
            if item.revoked:
                raise IntelError("out_of_order_revocation")
            return "stale"
        if latest and latest[1]:
            raise IntelError("revoked_object")
        self._db.execute(
            "INSERT INTO assertion(source,object,revision,generation,key,imported,"
            "payload,digest,revoked) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                source,
                item.id,
                revision,
                generation,
                index_key(item.kind, item.value),
                imported,
                encoded,
                digest,
                item.revoked,
            ),
        )
        return "inserted"

    def snapshot(self, evaluation_time: datetime, generation: int | None = None) -> Snapshot:
        stamp(evaluation_time)
        with self._operation():
            head, floor, _ = self._head()
            selected = head if generation is None else generation
            if type(selected) is not int or not floor <= selected <= head:
                raise IntelError("snapshot_unavailable")
            return Snapshot(self._store_id, selected, evaluation_time)

    def lookup(
        self, keys: tuple[str, ...], snapshot: Snapshot
    ) -> tuple[tuple[Source, Indicator, str], ...]:
        if len(keys) > _MAX_KEYS or any(len(key) > _MAX_KEY_LENGTH for key in keys):
            raise IntelError("lookup_capacity")
        if snapshot.store_id != self._store_id:
            raise IntelError("snapshot_scope_mismatch")
        stamp(snapshot.evaluation_time)
        with self._operation():
            self._db.execute("BEGIN")
            head, floor, _ = self._head()
            gen = snapshot.generation
            if type(gen) is not int or not floor <= gen <= head:
                raise IntelError("snapshot_unavailable")
            if not keys:
                return ()
            deadline = monotonic() + 0.1
            self._db.set_progress_handler(lambda: int(monotonic() >= deadline), 256)
            try:
                rows = self._db.execute(
                    _LOOKUP.format(",".join("?" for _ in keys)),
                    (*keys, gen, gen, gen, self._limits.candidates + 1),
                ).fetchall()
            finally:
                self._db.set_progress_handler(None, 0)
            if len(rows) > self._limits.candidates:
                raise IntelError("candidate_capacity")
            result = []
            try:
                for source, payload, imported, digest, key, obj, revision, revoked in rows:
                    if _hash(payload) != digest:
                        raise IntelError("storage_corruption")
                    item = _decode(payload, key, obj, revision, revoked)
                    result.append((self._sources[source], item, imported))
            except (ValidationError, KeyError):
                raise IntelError("storage_corruption") from None
            return tuple(result)

    def retire(self, source_id: str) -> int:
        with self._operation():
            if source_id not in self._sources:
                raise IntelError("unknown_source")
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            head, _, _ = self._head()
            if db.execute(
                "INSERT OR IGNORE INTO retired VALUES (?,?)", (source_id, head + 1)
            ).rowcount:
                head += 1
                db.execute("UPDATE config SET generation=?", (head,))
            db.commit()
            return head

    def purge_retired(self, source_id: str) -> int:
        """Delete at most one bounded chunk and invalidate snapshots needing the retired source."""
        with self._operation():
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            retired = db.execute(
                "SELECT generation FROM retired WHERE source=?", (source_id,)
            ).fetchone()
            if not retired:
                raise IntelError("source_not_retired")
            affected = db.execute(
                "DELETE FROM assertion WHERE seq IN"
                "(SELECT seq FROM assertion WHERE source=? LIMIT 1024)",
                (source_id,),
            ).rowcount
            if affected:
                db.execute(
                    "UPDATE config SET floor=max(floor,?),records=records-?", (retired[0], affected)
                )
            db.commit()
            return affected

    def diagnostics(self) -> dict[str, int]:
        with self._operation():
            head, floor, total = self._head()
            return {
                "generation": head,
                "oldest_generation": floor,
                "records": total,
                "database_bytes": self._db.execute("PRAGMA page_count").fetchone()[0]
                * self._db.execute("PRAGMA page_size").fetchone()[0],
            }

    def check_integrity(self) -> None:
        with self._operation():
            self._db.execute("BEGIN")
            if self._db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                raise IntelError("storage_corruption")
            if self._db.execute("SELECT count(*) FROM assertion").fetchone()[0] != self._head()[2]:
                raise IntelError("storage_corruption")
            for source, payload, digest, key, obj, revision, revoked in self._db.execute(
                "SELECT source,payload,digest,key,object,revision,revoked FROM assertion"
            ):
                if source not in self._sources or _hash(payload) != digest:
                    raise IntelError("storage_corruption")
                _decode(payload, key, obj, revision, revoked)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._db.close()
                self._closed = True

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _hash(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _decode(payload: str, key: str, obj: str, version: str, revoked: int) -> Indicator:
    try:
        item = Indicator.model_validate_json(payload)
    except ValidationError:
        raise IntelError("storage_corruption") from None
    if (index_key(item.kind, item.value), item.id, stamp(item.modified), item.revoked) != (
        key,
        obj,
        version,
        revoked,
    ):
        raise IntelError("storage_corruption")
    return item
