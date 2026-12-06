"""Shared Evidence Qualification v1 wire contract."""

from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, Field, model_validator

from humohunt.hunt_planner.model import Contract, EvidenceID, Identifier, canonical


class Claim(StrEnum):
    SEQUENCE = "ordered_scoped_sequence"
    SAMPLING = "historical_sampling_window"
    VISIBILITY = "temporal_visibility_change"
    INTELLIGENCE = "intelligence_lifecycle_limitation"


class Status(StrEnum):
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    MIXED = "mixed"
    INSUFFICIENT = "insufficient"
    DEGRADED = "degraded"


class Request(Contract):
    claim: Claim
    evidence: tuple[EvidenceID, ...] = Field(min_length=1, max_length=64)
    windows: tuple[Identifier, ...] = Field(default=(), max_length=17)
    expected_id: Annotated[str, Field(pattern=r"^qual_[a-f0-9]{64}$")] | None = None


class Coverage(Contract):
    """Independent collector/control-plane assertion, accepted only from the trusted adapter."""

    id: Identifier
    source: Identifier
    snapshot: Identifier
    tenant: Identifier
    entity: str
    since: AwareDatetime
    until: AwareDatetime
    family: Literal["windows.security", "windows.sysmon"]
    policy: Identifier
    privacy: Literal["standard", "strict"]
    health: Literal["verified", "interrupted", "unknown"]
    complete: bool = False
    retained_since: AwareDatetime
    retained_until: AwareDatetime
    evidence: tuple[EvidenceID, ...] = Field(min_length=1, max_length=64)
    interruptions: tuple[tuple[AwareDatetime, AwareDatetime], ...] = Field(default=(), max_length=8)

    @model_validator(mode="after")
    def intervals(self) -> Self:
        if (
            not self.retained_since <= self.since < self.until <= self.retained_until
            or any(not self.since <= start < end <= self.until for start, end in self.interruptions)
            or (self.complete and (self.health != "verified" or self.interruptions))
            or (self.health == "interrupted" and not self.interruptions)
            or len(set(self.evidence)) != len(self.evidence)
        ):
            raise ValueError("invalid_coverage_boundary")
        return self


class Boundary(Contract):
    source: str
    snapshot: str


class Lifecycle(Contract):
    assertion: str
    source: str
    revision: str
    snapshot: str
    valid_from: str
    valid_until: str | None
    observed: AwareDatetime
    evaluated: AwareDatetime
    at_observation: str
    at_evaluation: str
    conflicting: bool
    evidence_id: EvidenceID


class Cohort(Contract):
    revision: int
    windows: tuple[Identifier, ...]
    outcome: Literal["deviation", "expected"]


class Qualification(Contract):
    schema_version: Literal[1] = 1
    policy_version: Literal[1] = 1
    id: str
    claim: Claim
    status: Status
    proposition: str
    tenant: str
    entity: str
    hypothesis_id: str
    hypothesis_revision: int
    authorization: str
    since: AwareDatetime
    until: AwareDatetime
    evidence: tuple[EvidenceID, ...] = ()
    boundaries: tuple[Boundary, ...] = ()
    coverage: tuple[Coverage, ...] = ()
    lifecycle: tuple[Lifecycle, ...] = ()
    metric: str | None = None
    baseline_revisions: tuple[int, ...] = ()
    sample_counts: tuple[int, ...] = ()
    cohorts: tuple[Cohort, ...] = ()
    limitations: tuple[str, ...] = ()

    def export(self) -> str:
        return canonical(self)
