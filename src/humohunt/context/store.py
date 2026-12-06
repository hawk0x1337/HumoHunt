"""Persistent tenant-scoped historical context with explicit control-plane promotion."""

import hashlib
import json
import re
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from statistics import median
from types import TracebackType
from typing import Self

from pydantic import ValidationError

from humohunt.behavior.features import FeatureKind, extract
from humohunt.context.contract import (
    FORMAT_VERSION,
    Assessment,
    AssessmentKind,
    Config,
    ContextError,
    Lifecycle,
    Profile,
    Sample,
)
from humohunt.context.entities import Entity
from humohunt.data.model import NormalizedEvent, TimeBasis

_APP_ID = 0x48554354
_MAX_PAYLOAD = 8192
_MAX_SCOPE_PARTS = 4
_MAX_RETENTION = 128
_LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,96}")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc_second(stamp: datetime) -> int:
    if stamp.utcoffset() is None:
        raise ContextError("timezone_required")
    return int(stamp.astimezone(UTC).timestamp() // 1)


def _profile_key(entity: Entity, feature: FeatureKind, hour: int | None = None) -> tuple[str, str]:
    if (
        not _LABEL.fullmatch(entity.tenant)
        or len(entity.key) > _MAX_SCOPE_PARTS
        or any(not _LABEL.fullmatch(part) for part in entity.key)
    ):
        raise ContextError("invalid_entity_scope")
    key = _sha(json.dumps([entity.kind, entity.key, feature, hour], separators=(",", ":")).encode())
    return entity.tenant, key


def candidate_token(profile: Profile) -> str:
    """Revision for authorized review/CAS. It is not an authorization credential."""
    return _sha(profile.model_dump_json().encode())


class BaselineStore:
    """Single-owner connection. SQLite serializes concurrent process write transactions."""

    def __init__(self, path: Path, config: Config | None = None) -> None:
        self.config = config or Config()
        if (
            self.config.required_windows > self.config.max_windows
            or self.config.candidate_count_limit > self.config.max_events
            or (self.config.hourly and 3600 % self.config.window_seconds != 0)
        ):
            raise ContextError("invalid_configuration")
        self._config_id = _sha(self.config.model_dump_json().encode())
        try:
            self._db = sqlite3.connect(path, isolation_level=None, timeout=1)
        except sqlite3.Error:
            raise ContextError("context_io_failure") from None
        try:
            self._initialize()
        except BaseException:
            self.close()
            raise

    def _initialize(self) -> None:
        with self._operation() as db:
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("PRAGMA temp_store=MEMORY")
        with self._operation(write=True) as db:
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise ContextError("unsupported_journal_mode")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            app = db.execute("PRAGMA application_id").fetchone()[0]
            if not app and not version:
                if db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                    raise ContextError("unsupported_context_format")
                db.execute("CREATE TABLE configuration(id TEXT NOT NULL)")
                db.execute("INSERT INTO configuration VALUES(?)", (self._config_id,))
                db.execute(
                    "CREATE TABLE profiles(tenant TEXT, entity TEXT, stamp INTEGER,"
                    " payload BLOB NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(tenant,entity))"
                )
                db.execute(f"PRAGMA application_id={_APP_ID}")
                db.execute(f"PRAGMA user_version={FORMAT_VERSION}")
            elif (app, version) != (_APP_ID, FORMAT_VERSION):
                raise ContextError("unsupported_context_format")
            if db.execute("SELECT id FROM configuration LIMIT 2").fetchall() != [
                (self._config_id,)
            ]:
                raise ContextError("context_configuration_mismatch")
            if (
                db.execute(f"PRAGMA max_page_count={self.config.max_pages}").fetchone()[0]
                != self.config.max_pages
            ):
                raise ContextError("context_capacity")

    @contextmanager
    def _operation(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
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
                code = (getattr(exc, "sqlite_errorcode", 0) or 0) & 255
                reason = {
                    sqlite3.SQLITE_FULL: "context_capacity",
                    sqlite3.SQLITE_BUSY: "context_busy",
                    sqlite3.SQLITE_LOCKED: "context_busy",
                    sqlite3.SQLITE_CORRUPT: "context_corruption",
                    sqlite3.SQLITE_NOTADB: "context_corruption",
                }.get(code, "context_io_failure")
                raise ContextError(reason) from None
            raise

    @staticmethod
    def _read(db: sqlite3.Connection, key: tuple[str, str]) -> Profile | None:
        row = db.execute(
            "SELECT CASE WHEN length(payload)<=? THEN payload END,digest,stamp FROM profiles"
            " WHERE tenant=? AND entity=?",
            (_MAX_PAYLOAD, *key),
        ).fetchone()
        if row is None:
            return None
        payload, digest, stamp = row
        if not isinstance(payload, bytes) or digest != BaselineStore._checksum(key, payload):
            raise ContextError("context_corruption")
        try:
            profile = Profile.model_validate_json(payload)
        except ValidationError:
            raise ContextError("context_schema_invalid") from None
        if profile.last_start != stamp:
            raise ContextError("context_corruption")
        return profile

    @staticmethod
    def _checksum(key: tuple[str, str], payload: bytes) -> str:
        return _sha(json.dumps(key, separators=(",", ":")).encode() + b"\n" + payload)

    def _write(self, db: sqlite3.Connection, key: tuple[str, str], profile: Profile) -> None:
        payload = profile.model_dump_json().encode()
        if len(payload) > _MAX_PAYLOAD:
            raise ContextError("context_capacity")
        db.execute(
            "INSERT INTO profiles VALUES(?,?,?,?,?) ON CONFLICT(tenant,entity) DO UPDATE SET"
            " stamp=excluded.stamp,payload=excluded.payload,digest=excluded.digest",
            (*key, profile.last_start, payload, self._checksum(key, payload)),
        )

    def _key(self, entity: Entity, feature: FeatureKind, hour: int | None) -> tuple[str, str]:
        if self.config.hourly:
            if type(hour) is not int or not 0 <= hour < 24:  # noqa: PLR2004 - UTC hour
                raise ContextError("utc_hour_required")
        elif hour is not None:
            raise ContextError("utc_hour_not_configured")
        return _profile_key(entity, feature, hour)

    def snapshot(self, entity: Entity, feature: FeatureKind, *, hour: int | None = None) -> Profile:
        with self._operation() as db:
            return self._read(db, self._key(entity, feature, hour)) or Profile()

    def assess_retained_window(
        self,
        entity: Entity,
        feature: FeatureKind,
        start: int,
        evidence: Sequence[NormalizedEvent],
        reference: Profile,
    ) -> Assessment:
        """Evaluate a verified retained window without learning or promoting it."""
        if (
            start < 0
            or start % self.config.window_seconds
            or not 1 <= len(evidence) <= self.config.max_events
        ):
            raise ContextError("invalid_window")
        ids, issues, limits = self._observations(entity, feature, start, evidence)
        if issues or not ids:
            return self._assess(
                entity,
                feature,
                start,
                Profile(),
                len(ids),
                "unqualified_window",
                AssessmentKind.UNKNOWN,
                tuple(sorted(issues)),
            )
        return self._assess(
            entity,
            feature,
            start,
            reference,
            len(ids),
            "retained_window",
            limitations=tuple(sorted(limits)),
        )

    def observe(
        self,
        entity: Entity,
        feature: FeatureKind,
        start: int,
        evidence: Sequence[NormalizedEvent],
        *,
        suspicious_ids: frozenset[str] = frozenset(),
    ) -> Assessment:
        """Submit one complete caller-closed, aligned event-time window."""
        if type(start) is not int or not 0 <= start < 1 << 62 or start % self.config.window_seconds:
            raise ContextError("invalid_window")
        if not 1 <= len(evidence) <= self.config.max_events:
            raise ContextError("invalid_evidence_batch")
        if len(suspicious_ids) > self.config.max_events:
            raise ContextError("invalid_exclusion_batch")
        key = self._key(entity, feature, (start // 3600) % 24 if self.config.hourly else None)
        ids, issues, limits = self._observations(entity, feature, start, evidence)
        if issues or not ids:
            return self._assess(
                entity,
                feature,
                start,
                Profile(),
                len(ids),
                "unqualified_window",
                AssessmentKind.UNKNOWN,
                tuple(sorted(issues)),
            )
        suspicious = not ids.isdisjoint(suspicious_ids)
        signature = _sha(json.dumps([sorted(ids), suspicious], separators=(",", ":")).encode())
        with self._operation(write=True) as db:
            profile = self._read(db, key)
            if profile is None:
                if (
                    db.execute("SELECT count(*) FROM profiles").fetchone()[0]
                    >= self.config.max_profiles
                ):
                    return self._assess(
                        entity,
                        feature,
                        start,
                        Profile(),
                        len(ids),
                        "context_capacity",
                        AssessmentKind.DEGRADED_CONTEXT,
                    )
                profile = Profile()
            if profile.last_start is not None and start <= profile.last_start:
                if start == profile.last_start and signature != profile.last_digest:
                    raise ContextError("closed_window_conflict")
                decision = "duplicate_window" if start == profile.last_start else "late_window"
                return self._assess(
                    entity, feature, start, profile, len(ids), decision, AssessmentKind.UNKNOWN
                )
            result = self._assess(
                entity,
                feature,
                start,
                profile,
                len(ids),
                "candidate",
                limitations=tuple(sorted(limits)),
            )
            blocked = (
                suspicious
                or result.kind is AssessmentKind.DEVIATION
                or len(ids) > self.config.candidate_count_limit
            )
            if blocked:
                reason = (
                    "suspicious_excluded"
                    if suspicious
                    else "candidate_influence_limit"
                    if len(ids) > self.config.candidate_count_limit
                    else "deviation_excluded"
                )
                result = self._assess(
                    entity, feature, start, profile, len(ids), reason, result.kind
                )
                candidate: tuple[Sample, ...] = ()
            else:
                candidate = (
                    *[
                        sample
                        for sample in profile.candidate
                        if start - sample.start <= self.config.stale_seconds
                    ],
                    Sample(start=start, count=len(ids)),
                )[-self.config.max_windows :]
            self._write(
                db,
                key,
                Profile(
                    baseline_version=profile.baseline_version,
                    last_start=start,
                    last_digest=signature,
                    reference=profile.reference,
                    candidate=candidate,
                    degraded=blocked,
                ),
            )
            return result

    def _observations(
        self,
        entity: Entity,
        feature: FeatureKind,
        start: int,
        evidence: Sequence[NormalizedEvent],
    ) -> tuple[set[str], set[str], set[str]]:
        limits: set[str] = set()
        ids: set[str] = set()
        issues: set[str] = set()
        for event in evidence:
            if event.tenant_id != entity.tenant:
                raise ContextError("tenant_mismatch")
            quality = event.quality
            if (
                quality is None
                or quality.clock_uncertain
                or quality.time_fallback
                or event.time_basis not in (TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC)
                or event.event_time.utcoffset() is None
                or event.ingest_time.utcoffset() is None
                or event.event_time > event.ingest_time
            ):
                issues.add("unreliable_event_time")
                continue
            if not start <= _utc_second(event.event_time) < start + self.config.window_seconds:
                issues.add("observation_outside_window")
                continue
            if not _LABEL.fullmatch(event.event_id):
                issues.add("invalid_evidence_id")
                continue
            observation = extract(event)
            if feature not in {item.kind for item in observation.features}:
                issues.update(observation.limitations or ("feature_unavailable",))
                continue
            limits.update(observation.limitations)
            if (
                "source_version_unknown" in quality.flags
                or "source_version_unverified" in quality.flags
            ):
                limits.add("source_version_unverified")
            ids.add(event.event_id)
        return ids, issues, limits

    def _assess(  # noqa: PLR0917 - explicit assessment context
        self,
        entity: Entity,
        feature: FeatureKind,
        start: int,
        profile: Profile,
        count: int,
        decision: str,
        outcome: AssessmentKind | None = None,
        limitations: tuple[str, ...] = (),
    ) -> Assessment:
        reference = profile.reference
        lifecycle = Lifecycle.UNINITIALIZED
        center = spread = difference = None
        period = None
        kind = AssessmentKind.INSUFFICIENT_HISTORY
        if reference:
            period = (reference[0].start, reference[-1].start + self.config.window_seconds)
            if start - period[1] > self.config.stale_seconds:
                lifecycle = Lifecycle.STALE
            else:
                lifecycle = Lifecycle.DEGRADED if profile.degraded else Lifecycle.ESTABLISHED
                center = float(median(sample.count for sample in reference))
                spread = float(median(abs(sample.count - center) for sample in reference))
                difference = count - center
                kind = (
                    AssessmentKind.DEVIATION
                    if abs(difference) >= max(3, 3 * spread)
                    else AssessmentKind.DEGRADED_CONTEXT
                    if profile.degraded
                    else AssessmentKind.EXPECTED
                )
        elif profile.degraded:
            lifecycle = Lifecycle.DEGRADED
        elif profile.candidate or count:
            lifecycle = Lifecycle.LEARNING
        return Assessment(
            FORMAT_VERSION,
            outcome or kind,
            lifecycle,
            feature,
            decision,
            count,
            profile.baseline_version,
            len(reference),
            center,
            spread,
            difference,
            period,
            entity.quality,
            (*limitations, "caller_closed_observed_window"),
            (start // 3600) % 24 if self.config.hourly else None,
        )

    def promote(
        self, entity: Entity, feature: FeatureKind, reviewed_token: str, *, hour: int | None = None
    ) -> Profile:
        """Called by an authorized operator boundary, never by observe."""
        key = self._key(entity, feature, hour)
        with self._operation(write=True) as db:
            existing = self._read(db, key)
            if existing is None or candidate_token(existing) != reviewed_token:
                raise ContextError("candidate_revision_conflict")
            if existing.degraded or len(existing.candidate) < self.config.required_windows:
                raise ContextError("candidate_not_promotable")
            newest = existing.candidate[-1].start
            prior = tuple(
                sample
                for sample in existing.reference
                if newest - sample.start <= self.config.stale_seconds
            )
            reference = (*prior, *existing.candidate)[-self.config.max_windows :]
            updated = Profile(
                baseline_version=existing.baseline_version + 1,
                last_start=existing.last_start,
                last_digest=existing.last_digest,
                reference=reference,
            )
            self._write(db, key, updated)
            return updated

    def reset(
        self, entity: Entity, feature: FeatureKind, reviewed_token: str, *, hour: int | None = None
    ) -> Profile:
        """Reset statistics while preserving the closed-window replay watermark."""
        key = self._key(entity, feature, hour)
        with self._operation(write=True) as db:
            existing = self._read(db, key)
            if existing is None or candidate_token(existing) != reviewed_token:
                raise ContextError("candidate_revision_conflict")
            updated = Profile(
                baseline_version=existing.baseline_version + 1,
                last_start=existing.last_start,
                last_digest=existing.last_digest,
            )
            self._write(db, key, updated)
            return updated

    def expire(self, tenant: str, before: int, *, limit: int = 64) -> int:
        """Explicit retention. Deleting a profile ends its replay history."""
        if (
            not _LABEL.fullmatch(tenant)
            or type(limit) is not int
            or not 1 <= limit <= _MAX_RETENTION
        ):
            raise ContextError("invalid_retention_request")
        if type(before) is not int or not 0 <= before < 1 << 62:
            raise ContextError("invalid_retention_request")
        with self._operation(write=True) as db:
            rows = db.execute(
                "SELECT entity FROM profiles WHERE tenant=? AND stamp<?"
                " ORDER BY stamp,entity LIMIT ?",
                (tenant, before, limit),
            ).fetchall()
            for (entity_key,) in rows:
                key = (tenant, entity_key)
                self._read(db, key)
                db.execute("DELETE FROM profiles WHERE tenant=? AND entity=?", key)
            return len(rows)

    def diagnostics(self, tenant: str) -> dict[str, int]:
        if not _LABEL.fullmatch(tenant):
            raise ContextError("invalid_entity_scope")
        with self._operation() as db:
            return {
                "persisted_profiles": int(
                    db.execute(
                        "SELECT count(*) FROM profiles WHERE tenant=?", (tenant,)
                    ).fetchone()[0]
                ),
                "main_database_bytes": int(db.execute("PRAGMA page_count").fetchone()[0])
                * int(db.execute("PRAGMA page_size").fetchone()[0]),
            }

    def close(self) -> None:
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
