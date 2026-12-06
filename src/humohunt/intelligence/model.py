"""Public intelligence v1 contracts."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

TOKEN = re.compile(r"[a-zA-Z0-9_.:-]{1,128}")
MAX_OBJECTS = 1024
MAX_BYTES = 2 * 1024 * 1024
Text = Annotated[str, Field(min_length=1, max_length=128)]


class IntelError(RuntimeError):
    """Fixed codes without sourced payloads."""


class Kind(StrEnum):
    IP = "ip"
    CIDR = "cidr"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    URL = "url"
    SHA256 = "sha256"
    SHA1 = "sha1"
    MD5 = "md5"


class State(StrEnum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    UNVERIFIED = "unverified"
    CONFLICTED = "conflicted"


class Outcome(StrEnum):
    MATCH = "match"
    NO_MATCH = "no_match"
    UNKNOWN = "unknown"
    CONFLICTED = "conflicted"


def stamp(value: datetime) -> str:
    if value.utcoffset() is None:
        raise IntelError("timezone_required")
    try:
        return value.astimezone(UTC).isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        raise IntelError("invalid_timestamp") from None


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Source(Contract):
    """Local configuration passed by a trusted operator, never deserialized from a feed."""

    id: Text
    version: Text
    upstream: Text
    trust: Literal["unverified", "reviewed"] = "unverified"
    handling: Literal["local_only", "shareable"] = "local_only"

    @field_validator("id", "version", "upstream")
    @classmethod
    def token(cls, value: str) -> str:
        if not TOKEN.fullmatch(value):
            raise ValueError("invalid_token")
        return value


class Reference(Contract):
    kind: Literal["threat-actor", "malware", "campaign", "attack-pattern", "external"]
    id: Text
    technique: Annotated[str, Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")] | None = None

    relationship_id: Text | None = None

    @model_validator(mode="after")
    def validate_reference(self) -> "Reference":
        if (
            not TOKEN.fullmatch(self.id)
            or (self.technique and self.kind != "attack-pattern")
            or (self.relationship_id is not None and not TOKEN.fullmatch(self.relationship_id))
        ):
            raise ValueError("invalid_reference")
        return self


class Indicator(Contract):
    id: Text
    kind: Kind
    value: Annotated[str, Field(min_length=1, max_length=2048)]
    modified: datetime
    published: datetime | None = None
    valid_from: datetime
    valid_until: datetime | None = None
    revoked: bool = Field(default=False, strict=True)
    assertion: Literal["suspicious", "benign", "context"] = "context"
    confidence: Annotated[int, Field(strict=True, ge=0, le=100)] | None = None
    handling: Literal["local_only", "shareable"] = "local_only"
    references: tuple[Reference, ...] = Field(default=(), max_length=16)

    @field_validator("id")
    @classmethod
    def token(cls, value: str) -> str:
        if not TOKEN.fullmatch(value):
            raise ValueError("invalid_token")
        return value

    @field_validator("modified", "published", "valid_from", "valid_until", mode="before")
    @classmethod
    def explicit_timestamp(cls, value: object) -> object:
        if value is not None and not isinstance(value, str | datetime):
            raise ValueError("invalid_timestamp")
        return value

    @model_validator(mode="after")
    def timeline(self) -> "Indicator":
        dates = (self.modified, self.valid_from, self.published, self.valid_until)
        if any(item is not None and item.utcoffset() is None for item in dates):
            raise ValueError("timezone_required")
        if self.valid_until is not None and self.valid_from >= self.valid_until:
            raise ValueError("invalid_validity_interval")
        if self.published is not None and self.published > self.modified:
            raise ValueError("invalid_version_interval")
        return self


class Limits(Contract):
    rows: int = Field(default=250_000, strict=True, ge=1, le=1_000_000)
    pages: int = Field(default=65536, strict=True, ge=32, le=262144)
    candidates: int = Field(default=64, strict=True, ge=1, le=256)


@dataclass(frozen=True)
class Snapshot:
    store_id: str
    generation: int
    evaluation_time: datetime


@dataclass(frozen=True)
class ImportReceipt:
    generation: int
    inserted: int
    duplicate: int
    stale: int


@dataclass(frozen=True)
class Attribution:
    source: Source
    object_id: str
    modified: str
    published: str | None
    imported: str
    valid_from: str
    valid_until: str | None
    confidence: int | None
    handling: str
    references: tuple[Reference, ...]
    assertion: str
    state: State
    historical: bool


@dataclass(frozen=True)
class Enrichment:
    enrichment_id: str
    tenant: str
    evidence_id: str
    match_kind: Kind
    observation_field: str
    observation_time: str
    attribution: Attribution
    conflict: bool
    independent_groups: int
    limitations: tuple[str, ...]
    explanation: str = (
        "An intelligence assertion matches a qualified observation. Investigative context only."
    )
    schema_version: int = 1


@dataclass(frozen=True)
class Result:
    outcome: Outcome
    enrichments: tuple[Enrichment, ...] = ()
    limitations: tuple[str, ...] = ()
    schema_version: int = 1


class ImportAdapter(Protocol):
    """Optional TAXII/MISP/OpenCTI adapters return one bounded local import page."""

    def page(self, cursor: str | None) -> tuple[Literal["json", "stix"], bytes, str | None]: ...


class GraphConsumer(Protocol):
    """Optional sidecar integration, preserving assertion semantics and evidence ownership."""

    def accept_assertion(self, enrichment: Enrichment) -> None: ...
