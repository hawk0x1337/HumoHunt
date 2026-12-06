"""Typed bounded historical baseline contract."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from humohunt.behavior.features import FeatureKind

FORMAT_VERSION = 1


class ContextError(RuntimeError):
    """Fixed failure code, without telemetry or database messages."""


class Lifecycle(StrEnum):
    UNINITIALIZED = "uninitialized"
    LEARNING = "learning"
    ESTABLISHED = "established"
    DEGRADED = "degraded"
    STALE = "stale"


class AssessmentKind(StrEnum):
    EXPECTED = "expected"
    DEVIATION = "deviation"
    INSUFFICIENT_HISTORY = "insufficient_history"
    UNKNOWN = "unknown"
    DEGRADED_CONTEXT = "degraded_context"


class Config(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    version: int = Field(default=1, ge=1, le=2**31 - 1)
    window_seconds: int = Field(default=60, ge=1, le=3600)
    required_windows: int = Field(default=3, ge=3, le=16)
    max_windows: int = Field(default=8, ge=3, le=16)
    max_events: int = Field(default=128, ge=1, le=256)
    candidate_count_limit: int = Field(default=64, ge=1, le=256)
    stale_seconds: int = Field(default=86400, ge=1, le=31_536_000)
    hourly: bool = False
    max_profiles: int = Field(default=1024, ge=1, le=10000)
    max_pages: int = Field(default=4096, ge=32, le=65536)


class Sample(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    start: int
    count: int = Field(ge=1, le=256)


class Profile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    schema_version: Literal[1] = 1
    baseline_version: int = Field(default=0, ge=0)
    last_start: int | None = None
    last_digest: str | None = None
    degraded: bool = False
    candidate: tuple[Sample, ...] = Field(default=(), max_length=16)
    reference: tuple[Sample, ...] = Field(default=(), max_length=16)


@dataclass(frozen=True)
class Assessment:
    schema_version: int
    kind: AssessmentKind
    lifecycle: Lifecycle
    feature: FeatureKind
    decision: str
    count: int
    baseline_version: int
    reference_windows: int
    reference_median: float | None
    reference_mad: float | None
    deviation: float | None
    reference_period: tuple[int, int] | None
    identity_quality: str
    limitations: tuple[str, ...] = ()
    utc_hour: int | None = None
