"""Read-only, version-pinned SQLite adapters for qualified local sources."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Lock
from time import monotonic

from humohunt.graph.model import GraphError, Provenance, QueryLimits, Relation, Traversal
from humohunt.graph.store import _APP_ID, _FORMAT_VERSION, _MAX_STAMP, _MIN_STAMP, Graph, _bound
from humohunt.hunting.model import Query, QueryError
from humohunt.storage.contract import FORMAT_VERSION, MAX_RECORD_BYTES, StorageError, StoredEvidence
from humohunt.storage.sqlite_spool import _APPLICATION_ID, _read


def readonly(path: Path) -> sqlite3.Connection:
    try:
        db = sqlite3.connect(
            path.resolve(strict=True).as_uri() + "?mode=ro",
            uri=True,
            timeout=0.075,
            isolation_level=None,
            check_same_thread=False,
        )
    except (OSError, sqlite3.Error):
        raise QueryError("source_unavailable") from None
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA cache_size=-2048")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_RECORD_BYTES * 2)
    except sqlite3.Error:
        db.close()
        raise QueryError("source_unavailable") from None
    return db


def _check(db: sqlite3.Connection, application: int, version: int) -> None:
    if db.execute("PRAGMA application_id").fetchone() != (application,) or db.execute(
        "PRAGMA user_version"
    ).fetchone() != (version,):
        raise QueryError("unsupported_storage_version")


@dataclass(frozen=True)
class Boundary:
    version: int
    high: int
    first: int | None


class SpoolReader:
    """Use an explicitly authorized tenant path. Mixed-tenant candidates fail closed."""

    def __init__(self, path: Path, tenant: str) -> None:
        self.tenant = tenant
        self.db = readonly(path)
        self.lock = Lock()
        try:
            _check(self.db, _APPLICATION_ID, FORMAT_VERSION)
        except (QueryError, sqlite3.Error):
            self.db.close()
            raise QueryError("unsupported_storage_version") from None

    @contextmanager
    def read(self, deadline: float, cancel: Event) -> Iterator[Boundary]:
        if not self.lock.acquire(blocking=False):
            raise QueryError("source_busy")
        try:
            self.db.execute("BEGIN")
            self.db.set_progress_handler(
                lambda: int(monotonic() >= deadline or cancel.is_set()), 128
            )
            version = self.db.execute("PRAGMA data_version").fetchone()[0]
            high_row = self.db.execute(
                "SELECT seq FROM sqlite_sequence WHERE name='evidence'"
            ).fetchone()
            first = self.db.execute("SELECT seq FROM evidence ORDER BY seq LIMIT 1").fetchone()
            yield Boundary(version, high_row[0] if high_row else 0, first[0] if first else None)
        except StorageError as exc:
            raise QueryError(exc.code) from None
        except sqlite3.Error as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 255
            error = {
                sqlite3.SQLITE_INTERRUPT: "execution_deadline",
                sqlite3.SQLITE_BUSY: "source_busy",
                sqlite3.SQLITE_LOCKED: "source_busy",
            }.get(code, "source_read_failure")
            raise QueryError(error) from None
        finally:
            try:
                self.db.set_progress_handler(None, 0)
                if self.db.in_transaction:
                    self.db.rollback()
            finally:
                self.lock.release()

    def _checked(self, row: tuple[int, bytes, bytes]) -> StoredEvidence:
        item = _read(row)
        if item.event.tenant_id != self.tenant:
            raise QueryError("tenant_binding_violation")
        return item

    def by_id(self, evidence_id: str) -> StoredEvidence | None:
        row = self.db.execute(
            "SELECT seq,CASE WHEN length(payload)<=? THEN payload END,digest FROM evidence"
            " WHERE id=?",
            (MAX_RECORD_BYTES, evidence_id),
        ).fetchone()
        if row is None:
            return None
        item = self._checked(row)
        if item.event.event_id != evidence_id:
            raise QueryError("evidence_index_mismatch")
        return item

    def scan(self, after: int, limit: int, order: str) -> Iterator[StoredEvidence]:
        # These are complete static query strings. Only bound parameters are request-controlled.
        if order == "asc":
            clause = (
                "SELECT seq,CASE WHEN length(payload)<=? THEN payload END,digest FROM evidence"
                " WHERE seq>? ORDER BY seq LIMIT ?"
            )
        else:
            clause = (
                "SELECT seq,CASE WHEN length(payload)<=? THEN payload END,digest FROM evidence"
                " WHERE seq<? ORDER BY seq DESC LIMIT ?"
            )
        for row in self.db.execute(clause, (MAX_RECORD_BYTES, after, limit)):
            yield self._checked(row)

    def close(self) -> None:
        with self.lock:
            self.db.close()


class _GraphReadConnection(Graph):
    """Reuse the graph's bounded engine with SQLite-level write denial."""

    def __init__(self, path: Path, tenant: str) -> None:
        self._tenant = tenant
        self._lock = Lock()
        self._db = readonly(path)
        try:
            _check(self._db, _APP_ID, _FORMAT_VERSION)
            if self._db.execute("SELECT tenant FROM configuration LIMIT 2").fetchall() != [
                (tenant,)
            ]:
                raise QueryError("graph_scope_mismatch")  # noqa: TRY301
        except (QueryError, sqlite3.Error):
            self._db.close()
            raise


class GraphReader:
    def __init__(self, path: Path, tenant: str) -> None:
        self.tenant = tenant
        self._graph = _GraphReadConnection(path, tenant)

    def traverse(  # noqa: PLR0917
        self,
        root: str,
        query: Query,
        limits: QueryLimits,
        relation: Relation | None,
        deadline: float,
        cancel: Event,
        *,
        incoming: bool = False,
    ) -> tuple[Traversal, dict[str, Provenance], int]:
        graph = self._graph
        db = graph._db
        deadline = min(deadline, monotonic() + limits.milliseconds / 1000)
        try:
            with graph._operation():
                db.execute("BEGIN")
                db.set_progress_handler(
                    lambda: int(monotonic() >= deadline or cancel.is_set()), 128
                )
                try:
                    version = db.execute("PRAGMA data_version").fetchone()[0]
                    traversal = graph._walk(
                        root,
                        "in" if incoming else query.direction,
                        limits,
                        None,
                        _bound(query.since, _MIN_STAMP),
                        _bound(query.until, _MAX_STAMP),
                        relation,
                        deadline,
                    )
                    provenances = {}
                    for key in dict.fromkeys(edge.evidence_id for edge in traversal.edges):
                        if cancel.is_set() or monotonic() >= deadline:
                            raise QueryError("execution_deadline")
                        row = db.execute(
                            "SELECT metadata FROM node WHERE id=? AND kind='evidence'",
                            (bytes.fromhex(key),),
                        ).fetchone()
                        if row is not None:
                            provenances[key] = graph._decode_provenance(row[0])
                except sqlite3.OperationalError as exc:
                    if getattr(exc, "sqlite_errorcode", 0) == sqlite3.SQLITE_INTERRUPT:
                        raise QueryError("execution_deadline") from None
                    raise
                else:
                    return traversal, provenances, version
                finally:
                    db.set_progress_handler(None, 0)
        except (GraphError, ValueError, TypeError, IndexError):
            raise QueryError("graph_unavailable") from None

    def close(self) -> None:
        self._graph.close()
