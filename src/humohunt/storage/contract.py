"""Versioned storage and delivery boundary for normalized evidence."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from humohunt.data.model import NormalizedEvent

FORMAT_VERSION = 1
MAX_BATCH = 128
MAX_RECORD_BYTES = 256 * 1024
MAX_CONSUMERS = 8


class StorageError(RuntimeError):
    """Storage failures carry finite codes without evidence content."""

    def __init__(self, code: str, *, retryable: bool = False) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable


@dataclass(frozen=True)
class StoredEvidence:
    sequence: int
    event: NormalizedEvent


@dataclass(frozen=True)
class Receipt:
    sequence: int
    inserted: bool


DeliverySink = Callable[[Sequence[StoredEvidence]], Sequence[int]]


class EvidenceStore(Protocol):
    def append(self, event: NormalizedEvent) -> Receipt: ...
    def append_batch(self, events: Sequence[NormalizedEvent]) -> list[Receipt]: ...
    def replay(
        self,
        *,
        after: int = 0,
        limit: int = MAX_BATCH,
        source: str | None = None,
        evidence_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[StoredEvidence]: ...
    def pending(self, consumer: str, *, limit: int = MAX_BATCH) -> list[StoredEvidence]: ...
    def acknowledge(self, consumer: str, sequences: Sequence[int]) -> None: ...
    def register(self, consumer: str) -> None: ...
    def status(self, consumer: str | None = None) -> dict[str, int]: ...
    def expire(self, before: datetime, *, limit: int = MAX_BATCH) -> int: ...
    def close(self) -> None: ...
