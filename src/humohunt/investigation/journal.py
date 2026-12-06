"""Bounded single-owner local checkpoints for offline investigations."""

import hashlib
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Lock
from typing import BinaryIO, Literal, Self

from pydantic import Field, ValidationError

from humohunt.hunt_planner.model import Contract, Resources, canonical

from .model import Evidence, Report, StepRecord

_APP_ID = 0x4848494A
_MAX_BYTES = 256 * 1024
_MAX_ROWS = 256


class JournalError(RuntimeError):
    """Fixed diagnostic for storage refusal or invalid checkpoints."""


class Checkpoint(Contract):
    version: Literal[1] = 1
    plan_id: str
    hypothesis_id: str
    hypothesis_revision: int
    authorization_binding: str
    execution_policy: str
    expires_ns: int = Field(gt=0)
    attempts: int = Field(default=0, ge=0, le=24)
    scanned: int = Field(default=0, ge=0)
    returned: int = Field(default=0, ge=0)
    adaptation_rounds: int = Field(default=0, ge=0, le=1)
    cursor_restarts: int = Field(default=0, ge=0, le=1)
    follow_up_reserved: bool = False
    spent: Resources = Resources()
    pending: str | None = None
    records: tuple[StepRecord, ...] = Field(default=(), max_length=12)
    evidence: tuple[Evidence, ...] = Field(default=(), max_length=256)
    terminal: Report | None = None


def _lock_file(stream: BinaryIO) -> None:
    if sys.platform == "win32":
        import msvcrt  # noqa: PLC0415 - platform-specific locking

        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl  # noqa: PLC0415 - platform-specific locking

        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)


class Journal:
    """The named database and owner file belong in a private local directory."""

    def __init__(self, path: Path, *, rows: int = 64, pages: int = 8192) -> None:
        if not 1 <= rows <= _MAX_ROWS or not 8 <= pages <= 65536:  # noqa: PLR2004
            raise JournalError("journal_invalid_capacity")
        path = path.resolve()
        self._rows = rows
        self._mutex = Lock()
        self._active: set[str] = set()
        try:
            self._owner = path.with_suffix(path.suffix + ".owner").open("a+b")
        except OSError:
            raise JournalError("journal_io_failure") from None
        try:
            self._owner.seek(0)
            _lock_file(self._owner)
        except OSError:
            self._owner.close()
            raise JournalError("journal_owner_busy") from None
        try:
            self._db = sqlite3.connect(
                path, timeout=0.075, isolation_level=None, check_same_thread=False
            )
            try:
                self._initialize(pages)
            except BaseException:
                self._db.close()
                raise
        except sqlite3.Error as exc:
            self._owner.close()
            raise _failure(exc) from None
        except BaseException:
            self._owner.close()
            raise

    def _initialize(self, pages: int) -> None:
        self._db.execute("PRAGMA synchronous=EXTRA")
        with self._transaction() as db:
            if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise JournalError("journal_unsupported_format")
            fingerprint = (
                db.execute("PRAGMA application_id").fetchone()[0],
                db.execute("PRAGMA user_version").fetchone()[0],
            )
            if fingerprint == (0, 0):
                if db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                    raise JournalError("journal_unsupported_format")
                db.execute(f"PRAGMA application_id={_APP_ID}")
                db.execute("PRAGMA user_version=1")
                db.execute(
                    "CREATE TABLE checkpoints ("
                    "tenant TEXT NOT NULL, id TEXT NOT NULL, payload BLOB NOT NULL, "
                    "checksum BLOB NOT NULL, PRIMARY KEY(tenant,id)) WITHOUT ROWID"
                )
            elif fingerprint != (_APP_ID, 1):
                raise JournalError("journal_unsupported_format")
            if db.execute(f"PRAGMA max_page_count={pages}").fetchone() != (pages,):
                raise JournalError("journal_capacity")
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_BYTES + 4096)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._mutex:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                yield self._db
                self._db.commit()
            except BaseException as exc:
                if self._db.in_transaction:
                    self._db.rollback()
                if isinstance(exc, sqlite3.Error):
                    raise _failure(exc) from None
                raise

    @contextmanager
    def claim(self, investigation_id: str) -> Iterator[None]:
        with self._mutex:
            if investigation_id in self._active:
                raise JournalError("journal_duplicate_active")
            self._active.add(investigation_id)
        try:
            yield
        finally:
            with self._mutex:
                self._active.remove(investigation_id)

    def load(self, tenant: str, investigation_id: str) -> Checkpoint | None:
        with self._transaction() as db:
            row = db.execute(
                "SELECT payload, checksum FROM checkpoints WHERE tenant=? AND id=?",
                (tenant, investigation_id),
            ).fetchone()
        if row is None:
            return None
        payload, checksum = row
        if (
            not isinstance(payload, bytes)
            or len(payload) > _MAX_BYTES
            or hashlib.sha256(payload).digest() != checksum
        ):
            raise JournalError("journal_corrupt")
        try:
            return Checkpoint.model_validate_json(payload)
        except ValidationError:
            raise JournalError("journal_corrupt") from None

    def save(self, tenant: str, investigation_id: str, checkpoint: Checkpoint) -> None:
        payload = canonical(checkpoint).encode("ascii")
        if len(payload) > _MAX_BYTES:
            raise JournalError("journal_checkpoint_capacity")
        with self._transaction() as db:
            if (
                db.execute("SELECT count(*) FROM checkpoints").fetchone()[0] >= self._rows
                and not db.execute(
                    "SELECT 1 FROM checkpoints WHERE tenant=? AND id=?", (tenant, investigation_id)
                ).fetchone()
            ):
                raise JournalError("journal_capacity")
            db.execute(
                "INSERT INTO checkpoints VALUES(?,?,?,?) ON CONFLICT(tenant,id) "
                "DO UPDATE SET payload=excluded.payload, checksum=excluded.checksum",
                (tenant, investigation_id, payload, hashlib.sha256(payload).digest()),
            )

    def forget_terminal(self, tenant: str, investigation_id: str) -> bool:
        """Explicit retention operation for a trusted local operator."""
        with self.claim(investigation_id):
            checkpoint = self.load(tenant, investigation_id)
            if checkpoint is None or checkpoint.terminal is None:
                return False
            with self._transaction() as db:
                db.execute(
                    "DELETE FROM checkpoints WHERE tenant=? AND id=?", (tenant, investigation_id)
                )
            return True

    def reserve_follow_up(self, tenant: str, investigation_id: str) -> bool:
        """Consume one continuation allowance on a retained terminal checkpoint."""
        with self.claim(investigation_id):
            checkpoint = self.load(tenant, investigation_id)
            if checkpoint is None or checkpoint.terminal is None or checkpoint.follow_up_reserved:
                return False
            self.save(
                tenant,
                investigation_id,
                checkpoint.model_copy(update={"follow_up_reserved": True}),
            )
            return True

    def close(self) -> None:
        with self._mutex:
            if self._active:
                raise JournalError("journal_active")
            self._db.close()
            self._owner.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _failure(error: sqlite3.Error) -> JournalError:
    code = getattr(error, "sqlite_errorcode", 0) & 255
    return JournalError(
        {
            sqlite3.SQLITE_BUSY: "journal_busy",
            sqlite3.SQLITE_LOCKED: "journal_busy",
            sqlite3.SQLITE_FULL: "journal_capacity",
            sqlite3.SQLITE_CORRUPT: "journal_corrupt",
            sqlite3.SQLITE_NOTADB: "journal_corrupt",
            sqlite3.SQLITE_TOOBIG: "journal_checkpoint_capacity",
        }.get(code, "journal_io_failure")
    )
