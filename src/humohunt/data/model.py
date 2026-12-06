"""
Core data-plane records.

- ``RawRecord``: one framed input record (one NDJSON line), bytes preserved, with its hash.
- ``TimeEvidence``: every time value a record carries, typed, nothing discarded.
- ``NormalizedEvent``: an OCSF event plus provenance (evidence ID, raw hash, time basis).
- ``QuarantineRecord``: input that could not be parsed — kept, never silently dropped.

The ``event_id`` is the evidence ID that agents cite (SPEC §1, principle "no evidence, no claim").
It is derived deterministically from tenant, source and the exact raw bytes, so re-ingesting the
same record yields the same ID (idempotency) and different records never share one.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class TimeBasis(StrEnum):
    """How ``NormalizedEvent.event_time`` was obtained — consumers must not assume UTC blindly."""

    HOST_UTC = "host_utc"  # UTC stamped by the host (e.g. Sysmon UtcTime)
    RECORD_UTC = "record_utc"  # timezone-aware record timestamp (e.g. TimeCreated ...Z)
    LOCAL_CORRECTED = "local_corrected"  # naive local time + offset estimated for this host
    LOCAL_UNVERIFIED = "local_unverified"  # naive local time, no offset known: read as UTC, flagged
    COLLECTOR = "collector"  # only a collector/shipper timestamp was available
    MISSING = "missing"  # no usable time at all (event_time = ingest_time, flagged)


class MappingStatus(StrEnum):
    MAPPED = "mapped"
    UNMAPPED_EVENT_TYPE = "unmapped_event_type"  # valid record, no OCSF mapping yet: kept, counted


class QuarantineReason(StrEnum):
    OVERSIZE = "oversize"
    INVALID_JSON = "invalid_json"
    NOT_AN_OBJECT = "not_an_object"
    MISSING_REQUIRED_FIELD = "missing_required_field"
    BAD_FIELD_VALUE = "bad_field_value"
    SCHEMA_VIOLATION = "schema_violation"


class RawRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    source: str  # file name or stream name
    line_no: int
    raw: str = Field(exclude=True, repr=False)
    raw_sha256: str
    decode_errors: bool = False


class TimeEvidence(BaseModel):
    """All time fields found on a record (parsed). ``None`` means absent or unparseable."""

    model_config = ConfigDict(frozen=True)

    host_utc: datetime | None = None  # Sysmon UtcTime (naive in source, defined as UTC)
    record_time: datetime | None = None  # TimeCreated (aware if the source said so, else naive)
    local_time: datetime | None = None  # EventTime (naive local)
    collector_time: datetime | None = None  # @timestamp (aware, set by the shipper)
    originals: dict[str, str] = Field(default_factory=dict)  # field -> original string


class FieldAvailability(StrEnum):
    PRESENT = "present"
    MISSING = "missing"
    INVALID = "invalid"
    REDACTED = "redacted"
    REMOVED = "removed"
    UNSUPPORTED = "unsupported"
    UNKNOWN = "unknown"


class EvidenceQuality(BaseModel):
    """Bounded transformation metadata outside the OCSF projection."""

    model_config = ConfigDict(frozen=True)

    schema_version: Literal[1] = 1
    mapping_version: int = 2
    field_actions: dict[
        Annotated[str, Field(max_length=64)], Annotated[str, Field(max_length=32)]
    ] = Field(default_factory=dict, max_length=80)
    field_availability: dict[Annotated[str, Field(max_length=64)], FieldAvailability] = Field(
        default_factory=dict, max_length=40
    )
    source_version: int | None = None
    privacy_mode: str | None = None
    schema_validated: bool
    time_fallback: bool
    clock_uncertain: bool
    flags: tuple[Annotated[str, Field(max_length=64)], ...] = Field(default=(), max_length=16)


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_id: str
    tenant_id: str
    source_type: str  # e.g. "windows.sysmon", "windows.security"
    event_code: int
    host: str | None
    raw_sha256: str
    source: str
    line_no: int
    ingest_time: datetime
    event_time: datetime  # always timezone-aware UTC; see time_basis for trust level
    time_basis: TimeBasis
    time_evidence: TimeEvidence
    clock_offset_seconds: float | None = None  # applied local->UTC offset, if any
    mapping: MappingStatus
    ocsf: dict[str, Any] | None  # None when mapping == UNMAPPED_EVENT_TYPE
    quality: EvidenceQuality | None = None
    notes: tuple[str, ...] = ()  # normalization remarks (derived values, placeholders seen, ...)


class QuarantineRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    source: str
    line_no: int
    reason: QuarantineReason
    detail: str
    raw_sha256: str
    raw_excerpt: str  # compatibility field; producers leave this empty


def make_event_id(tenant_id: str, source_type: str, raw_sha256: str) -> str:
    digest = hashlib.sha256(f"{tenant_id}\x1f{source_type}\x1f{raw_sha256}".encode()).hexdigest()
    return f"ev_{digest[:40]}"
