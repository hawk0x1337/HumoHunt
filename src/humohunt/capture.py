"""Bounded local capture intervals. This module has no analytical dependencies."""

from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from threading import Lock
from time import monotonic
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

Token = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.:/-]{1,128}$")]
EvidenceID = Annotated[str, Field(pattern=r"^ev_[a-f0-9]{40}$")]
_REF = re.compile(r"^cap_[a-f0-9]{64}$")
_EVIDENCE = re.compile(r"^ev_[a-f0-9]{40}$")
_MAX_PROOF_EVIDENCE = 32
_MAX_UNCERTAINTY_MS = 1000
_MAX_INTERVAL = timedelta(hours=24)


class Contract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class Visibility(StrEnum):
    VERIFIED = "verified"
    INTERRUPTED = "interrupted"
    PARTIAL = "partial"
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"
    PRIVACY_RESTRICTED = "privacy_restricted"
    UNQUALIFIED = "unqualified"
    EXPIRED = "expired"


class Comparability(StrEnum):
    COMPARABLE = "comparable"
    NONCOMPARABLE = "noncomparable"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class SourceIdentity(Contract):
    tenant: Token
    asset: Token
    boot: Token | None = None
    source: Token
    channel: Annotated[str, Field(min_length=1, max_length=128)]
    collector: Token
    configuration: Token
    family: Literal["windows.security", "windows.sysmon"]
    event_codes: tuple[int, ...] = Field(min_length=1, max_length=32)
    privacy: Literal["standard", "strict"]
    uncertainty_ms: int = Field(ge=0, le=60_000)


class Interval(Contract):
    schema_version: Literal[1] = 1
    policy_version: Literal[1] = 1
    id: str
    identity: SourceIdentity
    epoch: str
    since: AwareDatetime
    until: AwareDatetime
    state: Visibility
    reason: str
    start_checkpoint: str | None = None
    end_checkpoint: str | None = None
    witness: str | None = None
    evidence: tuple[EvidenceID, ...] = ()


class Access(Contract):
    """Issued by the trusted live authorization adapter on each read."""

    tenant: Token
    asset: Token
    boot: Token | None
    since: AwareDatetime
    until: AwareDatetime
    source: Token
    channel: Annotated[str, Field(min_length=1, max_length=128)]
    configuration: Token
    collector: Token
    retained_since: AwareDatetime
    retained_until: AwareDatetime
    evidence: tuple[EvidenceID, ...] = Field(max_length=64)


class Comparison(Contract):
    status: Comparability
    reason: str
    intervals: tuple[Interval, ...] = ()
    retained_since: AwareDatetime | None = None
    retained_until: AwareDatetime | None = None


def _now() -> datetime:
    return datetime.now(UTC)


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class CaptureError(RuntimeError):
    """Fixed diagnostic from the capture registry."""


class Registry:
    """Single-process bounded witness store with no durable continuity across restart."""

    def __init__(
        self, *, capacity: int = 128, active: int = 4, ttl: timedelta = timedelta(hours=1),
        clock: Callable[[], datetime] = _now, ticks: Callable[[], float] = monotonic,
    ) -> None:
        if not 1 <= capacity <= 1024 or not 1 <= active <= 16 or not timedelta(0) < ttl <= _MAX_INTERVAL:  # noqa: PLR2004
            raise CaptureError("invalid_capture_capacity")
        self._clock, self._ticks = clock, ticks
        self._ttl = ttl
        self._items: deque[tuple[Interval, float]] = deque(maxlen=capacity)
        self._active: set[SourceIdentity] = set()
        self._limit = active
        self._lock = Lock()

    def start(self, identity: SourceIdentity) -> Recorder:
        with self._lock:
            if len(self._active) >= self._limit or any(
                (item.tenant, item.asset, item.source, item.channel)
                == (identity.tenant, identity.asset, identity.source, identity.channel)
                for item in self._active
            ):
                raise CaptureError("capture_active_capacity")
            recorder = Recorder(self, identity)
            self._active.add(identity)
            return recorder

    def _publish(self, interval: Interval) -> None:
        with self._lock:
            self._items.append((interval, self._ticks()))

    def _release(self, identity: SourceIdentity) -> None:
        with self._lock:
            self._active.remove(identity)

    def compare(self, handles: tuple[str, str], authorize: Callable[[], Access | None]) -> Comparison:
        if len(handles) != 2 or handles[0] == handles[1] or not all(_REF.fullmatch(key) for key in handles):
            return Comparison(status=Comparability.UNKNOWN, reason="invalid_interval_reference")
        grant = authorize()
        if grant is None:
            return Comparison(status=Comparability.UNKNOWN, reason="interval_unavailable")
        with self._lock:
            selected = tuple(
                sorted(
                    ((item, tick) for item, tick in self._items if item.id in handles),
                    key=lambda pair: pair[0].since,
                )
            )
        items = tuple(item for item, _ in selected)
        if len(items) != len(handles) or any(not _allowed(item, grant) for item in items):
            return Comparison(status=Comparability.UNKNOWN, reason="interval_unavailable")
        if authorize() != grant:
            return Comparison(status=Comparability.UNKNOWN, reason="interval_unavailable")
        now, tick = self._clock(), self._ticks()
        if now.utcoffset() is None or any(
            now < item.until or now - item.until >= self._ttl
            or not 0 <= tick - published < self._ttl.total_seconds()
            for item, published in selected
        ):
            return Comparison(status=Comparability.UNKNOWN, reason="interval_expired_or_clock_unverified")
        return _compare(items, grant)


def _allowed(item: Interval, grant: Access) -> bool:
    binding = item.identity
    return (
        (binding.tenant, binding.asset, binding.boot, binding.source, binding.channel,
         binding.configuration, binding.collector)
        == (grant.tenant, grant.asset, grant.boot, grant.source, grant.channel,
            grant.configuration, grant.collector)
        and grant.since <= item.since < item.until <= grant.until
        and set(item.evidence) <= set(grant.evidence)
    )


def _compare(items: tuple[Interval, ...], grant: Access) -> Comparison:
    first, second = items
    a, b = first.identity, second.identity
    if any(not grant.retained_since <= item.since < item.until <= grant.retained_until for item in items):
        return Comparison(status=Comparability.UNKNOWN, reason="retention_boundary_unverified")
    if (
        (a.family, a.event_codes, a.privacy, a.collector) != (b.family, b.event_codes, b.privacy, b.collector)
        or first.until - first.since != second.until - second.since
        or first.until + timedelta(milliseconds=a.uncertainty_ms + b.uncertainty_ms) > second.since
    ):
        return Comparison(status=Comparability.NONCOMPARABLE, reason="interval_scope_or_boundary_mismatch")
    states = {item.state for item in items}
    if states == {Visibility.VERIFIED}:
        status, reason = Comparability.COMPARABLE, "verified_scoped_continuity"
    elif states == {Visibility.VERIFIED, Visibility.INTERRUPTED}:
        status, reason = Comparability.PARTIAL, "verified_scoped_interruption"
    elif states & {Visibility.UNKNOWN, Visibility.UNQUALIFIED, Visibility.UNAVAILABLE, Visibility.EXPIRED}:
        status, reason = Comparability.UNKNOWN, "continuity_unverified"
    else:
        status, reason = Comparability.PARTIAL, "coverage_limited"
    return Comparison(
        status=status, reason=reason, intervals=items, retained_since=grant.retained_since,
        retained_until=grant.retained_until,
    )


class Recorder:
    """Trusted sensor/source capability. Transitions are serialized per source."""

    def __init__(self, registry: Registry, identity: SourceIdentity) -> None:
        self._registry, self.identity = registry, identity
        self.epoch = uuid4().hex
        self._lock = Lock()
        self._since = self._last = registry._clock()
        if self._since.utcoffset() is None:
            raise CaptureError("capture_clock_unqualified")
        self._tick = registry._ticks()
        self._attached = False
        self._closed = False
        self._uncertain = False
        self._gap: Visibility | None = None
        self._checkpoint: str | None = None
        self._begin_checkpoint: str | None = None
        self._evidence: set[str] = set()
        self._overflow = False

    def _time(self) -> datetime:
        now, tick = self._registry._clock(), self._registry._ticks()
        if now.utcoffset() is None or now < self._last or tick < self._tick:
            self._uncertain = True
            return self._last
        drift = abs((now - self._last).total_seconds() - (tick - self._tick))
        self._uncertain |= drift > max(0.25, self.identity.uncertainty_ms / 1000)
        self._last, self._tick = now, tick
        return now

    def _finish(self, now: datetime, state: Visibility, reason: str, witness: str | None = None) -> str | None:
        if now <= self._since:
            return None
        if self._uncertain or now - self._since > _MAX_INTERVAL:
            state, reason, witness = Visibility.UNQUALIFIED, "capture_clock_or_duration_unqualified", None
        item = Interval(
            id="", identity=self.identity, epoch=self.epoch, since=self._since, until=now,
            state=state, reason=reason, start_checkpoint=self._begin_checkpoint,
            end_checkpoint=self._checkpoint, witness=witness, evidence=tuple(sorted(self._evidence)),
        )
        payload = json.dumps(item.model_dump(mode="json", exclude={"id"}), sort_keys=True, separators=(",", ":"))
        identifier = "cap_" + _hash(payload)
        self._registry._publish(item.model_copy(update={"id": identifier}))
        self._since, self._begin_checkpoint = now, self._checkpoint
        self._evidence.clear()
        self._overflow = False
        return identifier

    def attached(self) -> str | None:
        with self._lock:
            if self._closed or self._attached:
                return None
            identifier = self._finish(
                self._time(), self._gap or Visibility.UNKNOWN, "source_attachment_boundary"
            )
            self._attached = True
            self._gap = None
            return identifier

    def limited(self) -> None:
        with self._lock:
            self._overflow = True

    def acknowledged(self, evidence_id: str) -> None:
        with self._lock:
            if self._closed or not self._attached or not _EVIDENCE.fullmatch(evidence_id):
                return
            if len(self._evidence) >= _MAX_PROOF_EVIDENCE and evidence_id not in self._evidence:
                self._overflow = True
            else:
                self._evidence.add(evidence_id)

    def checkpoint(self, bookmark_digest: str) -> None:
        with self._lock:
            if not self._closed and re.fullmatch(r"[a-f0-9]{64}", bookmark_digest):
                self._checkpoint = bookmark_digest

    def attest(self, witness: str) -> str | None:
        """A trusted adapter confirms scoped continuity since attachment or previous boundary."""
        with self._lock:
            if self._closed or not self._attached:
                return None
            now = self._time()
            if (
                self._checkpoint is None or self._checkpoint == self._begin_checkpoint
                or not re.fullmatch(r"[a-f0-9]{64}", witness)
                or self.identity.uncertainty_ms > _MAX_UNCERTAINTY_MS or self._overflow
            ):
                return self._finish(now, Visibility.PARTIAL, "continuity_evidence_incomplete")
            state = Visibility.PRIVACY_RESTRICTED if self.identity.privacy == "strict" else Visibility.VERIFIED
            return self._finish(now, state, "source_continuity_attested", witness)

    def interrupted(self, *, unavailable: bool = False) -> None:
        with self._lock:
            if self._closed:
                return
            now = self._time()
            if self._gap is None:
                self._finish(now, Visibility.PARTIAL if self._attached else Visibility.UNKNOWN, "source_interrupted")
            self._attached = False
            self._gap = Visibility.UNAVAILABLE if unavailable else Visibility.INTERRUPTED

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._finish(self._time(), self._gap or Visibility.UNKNOWN, "collector_closed")
                self._closed = True
                self._registry._release(self.identity)
